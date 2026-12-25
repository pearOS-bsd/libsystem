/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * container_traverse_directory and its nodes, written from the behaviour of libsystem_containermanager of macOS 26.7.2: a walk of a
 * directory tree, depth first, with getattrlistbulk, which hands every entry to a block.
 */
#include "cm.h"
#include <sys/attr.h>
#include <sys/vnode.h>

/* traverse flags */
#define SKIP_ROOT		1	/* the directory asked for is not handed to the node handler */
#define SKIP_DIRECTORIES	2	/* nor is any directory */
/* what to ask the file system for */
#define WANT_UID	1
#define WANT_GID	2
#define WANT_MODE	4
#define WANT_FLAGS	8
#define WANT_DP_CLASS	0x10
#define WANT_ACL	0x20
#define WANT_FILE_ID	0x40
#define WANT_LINKS	0x80
#define WANT_ALLOC	0x100
#define WANT_PARENT_FD	0x200

typedef struct node {		/* 0x60 bytes, the library's layout */
	uint64_t file_id, alloc_size;
	char *path;
	size_t path_length;
	char *name;
	size_t name_length;
	uint64_t flags;
	uint32_t type, count, dp_class, uid, gid, links;
	int parent_fd;
	uint16_t mode;
	uint8_t has_acl, depth, owns_path, owns_name;
} node;

struct attributes {
	uint32_t error, type, uid, gid, mode, flags, dp_class, count, mount_status;
	uint64_t file_id, alloc_size;
	const char *name;
	size_t name_length;
	bool has_acl;
};

/* one record of fgetattrlist or getattrlistbulk; false: it does not fit in the buffer */
static bool
parse(const char *p, const char *end, struct attributes *a)
{
	uint32_t length;
	attribute_set_t got;
	const char *q, *limit;

	memset(a, 0, sizeof(*a));
	if (end - p < 24) return false;
	memcpy(&length, p, 4);
	if (length < 24 || length > (size_t)(end - p)) return false;
	limit = p + length;
	memcpy(&got, p + 4, sizeof(got));
	q = p + 24;
#define TAKE(dst, size) do { if ((size_t)(limit - q) < (size)) return false; memcpy(dst, q, size); q += size; } while (0)
#define FIELD(set, bit, dst) do { if (got.set & (bit)) TAKE(&dst, sizeof(dst)); } while (0)
	FIELD(commonattr, ATTR_CMN_ERROR, a->error);
	if (got.commonattr & ATTR_CMN_NAME) {
		attrreference_t r;
		const char *at = q;
		TAKE(&r, sizeof(r));
		if (r.attr_dataoffset < 0 || (size_t)(limit - at) < (size_t)r.attr_dataoffset + r.attr_length || r.attr_length == 0) return false;
		a->name = at + r.attr_dataoffset;
		a->name_length = r.attr_length - 1;
	}
	FIELD(commonattr, ATTR_CMN_OBJTYPE, a->type);
	FIELD(commonattr, ATTR_CMN_OWNERID, a->uid);
	FIELD(commonattr, ATTR_CMN_GRPID, a->gid);
	FIELD(commonattr, ATTR_CMN_ACCESSMASK, a->mode);
	FIELD(commonattr, ATTR_CMN_FLAGS, a->flags);
	if (got.commonattr & ATTR_CMN_EXTENDED_SECURITY) {
		attrreference_t r;
		const char *at = q;
		uint32_t magic, entries;
		TAKE(&r, sizeof(r));
		if (r.attr_length >= 44 && r.attr_dataoffset >= 0 && (size_t)(limit - at) >= (size_t)r.attr_dataoffset + r.attr_length) {
			memcpy(&magic, at + r.attr_dataoffset, 4);
			memcpy(&entries, at + r.attr_dataoffset + 36, 4);
			a->has_acl = magic == 0x012cc16d && entries != (uint32_t)-1;
		}
	}
	FIELD(commonattr, ATTR_CMN_FILEID, a->file_id);
	FIELD(commonattr, ATTR_CMN_DATA_PROTECT_FLAGS, a->dp_class);
	FIELD(dirattr, ATTR_DIR_ENTRYCOUNT, a->count);
	FIELD(dirattr, ATTR_DIR_MOUNTSTATUS, a->mount_status);
	if (a->type != VDIR) FIELD(fileattr, ATTR_FILE_LINKCOUNT, a->count);
	FIELD(fileattr, ATTR_FILE_ALLOCSIZE, a->alloc_size);
#undef FIELD
#undef TAKE
	return true;
}

/* 1 go on, 2 stop, 3 do not go into this directory */
static int
call_handler(int dir_fd, uint64_t traverse_flags, char *path, size_t path_length, const char *name, size_t name_length, unsigned depth,
    const struct attributes *a, bool parent, bool (^handler)(node *, bool *))
{
	static const uint16_t type_bits[] = { 0, 0100000, 0040000, 0060000, 0020000, 0120000, 0140000, 0010000 };
	node n = { 0 };
	bool descend = true, go;

	if ((traverse_flags & SKIP_DIRECTORIES) && a->type == VDIR) return 1;
	n.parent_fd = parent && dir_fd >= 0 ? dup(dir_fd) : -1;
	n.file_id = a->file_id;
	n.alloc_size = a->alloc_size;
	n.path = path;
	n.path_length = path_length;
	n.name = (char *)name;
	n.name_length = name_length;
	n.flags = a->flags;
	n.type = a->type;
	n.count = n.links = a->count;
	n.dp_class = a->dp_class;
	n.uid = a->uid;
	n.gid = a->gid;
	n.mode = a->mode & 0xfff;
	if (a->type >= 1 && a->type <= 7) n.mode |= type_bits[a->type];
	n.has_acl = a->has_acl;
	n.depth = (uint8_t)depth;
	go = handler(&n, &descend);
	if (n.parent_fd >= 0) close(n.parent_fd);
	return !go ? 2 : descend ? 1 : 3;
}

/* ======== the walk's state: a stack of directories being read, one path, buffers ======== */

struct continuation {
	struct continuation *next;
	char *buffer;			/* NULL: taken away for a deeper directory, read again later */
	uint32_t processed, seen;	/* entries handed out; entries passed in the current listing */
	int fd;
	uint16_t count, index;		/* of the records in the buffer */
};

struct buffer { struct buffer *next; };

struct state {				/* 0x420 bytes, the library's layout */
	struct continuation *stack;
	struct buffer *buffers;
	struct continuation *spare;
	char path[0x400];
	uint16_t length;
	uint8_t allocated, depth;
};

#define BUFFER_SIZE	0x4000

EXPORT void _container_traverse_state_init(struct state *s) { memset(s, 0, sizeof(*s)); }

EXPORT void
_container_traverse_continuation_push(struct state *s, struct continuation *c)
{
	c->next = s->stack;
	s->stack = c;
	s->depth++;
}

EXPORT struct continuation *
_container_traverse_continuation_pop(struct state *s)
{
	struct continuation *c = s->stack;

	if (c) {
		s->stack = c->next;
		s->depth--;
	}
	return c;
}

EXPORT void
_container_traverse_continuation_free(struct state *s, struct continuation *c)
{
	if (c->buffer) {
		((struct buffer *)c->buffer)->next = s->buffers;
		s->buffers = (struct buffer *)c->buffer;
	}
	if (c->fd >= 0) close(c->fd);
	c->fd = -1;
	c->next = s->spare;
	s->spare = c;
}

/* a free buffer; past 16 of them, the one of the directory furthest from the walk */
EXPORT char *
_container_traverse_get_attr_buf(struct state *s)
{
	struct buffer *b = s->buffers;
	struct continuation *far = NULL;

	if (b) {
		s->buffers = b->next;
		return (char *)b;
	}
	if (s->allocated < 16) {
		s->allocated++;
		return malloc(BUFFER_SIZE);
	}
	for (struct continuation *c = s->stack; c; c = c->next)
		if (c->buffer) far = c;
	if (far == NULL) return NULL;
	char *taken = far->buffer;
	far->buffer = NULL;
	far->seen = 0;
	far->count = far->index = 0;
	if (far->fd >= 0) close(far->fd);
	far->fd = -1;
	return taken;
}

EXPORT struct continuation *
_container_traverse_continuation_create(struct state *s)
{
	struct continuation *c = s->spare;

	if (c) s->spare = c->next;
	else if ((c = calloc(1, sizeof(*c))) == NULL) return NULL;
	if ((c->buffer = _container_traverse_get_attr_buf(s)) == NULL) {
		free(c);
		return NULL;
	}
	c->processed = c->seen = 0;
	c->fd = -1;
	c->count = c->index = 0;
	_container_traverse_continuation_push(s, c);
	return c;
}

EXPORT void
_container_traverse_state_deinit(struct state *s)
{
	struct continuation *c;

	while ((c = _container_traverse_continuation_pop(s)) != NULL) _container_traverse_continuation_free(s, c);
	while (s->buffers) {
		struct buffer *b = s->buffers;
		s->buffers = b->next;
		free(b);
	}
	while (s->spare) {
		c = s->spare;
		s->spare = c->next;
		free(c);
	}
}

EXPORT bool
_container_traverse_path_push(struct state *s, const char *name, size_t length)
{
	size_t total = s->length + 1 + length;

	if (total <= 0x3ff) {
		s->path[s->length] = '/';
		memcpy(s->path + s->length + 1, name, length);
		s->path[total] = 0;
		s->length = (uint16_t)total;
	}
	return total < 0x400;
}

/* cuts the path at its last slash */
EXPORT void
_container_traverse_path_pop(struct state *s)
{
	size_t at = 0;

	for (size_t n = s->length; n; n--)
		if (s->path[n - 1] == '/') {
			at = n - 1;
			break;
		}
	s->path[at] = 0;
	s->length = (uint16_t)at;
}

/* what follows the last slash; NULL without one */
EXPORT const char *
_container_traverse_get_last_path_component(const char *path, size_t length, size_t *component_length)
{
	for (size_t n = length; n; n--)
		if (path[n - 1] == '/') {
			*component_length = length - n;
			return path + n;
		}
	return NULL;
}

EXPORT bool
container_traverse_directory(const char *path, uint64_t traverse_flags, uint64_t want, int *error, bool (^handler)(node *, bool *),
    bool (^leave)(const char *))
{
	struct attrlist list = { .bitmapcount = ATTR_BIT_MAP_COUNT };
	struct state s;
	struct continuation *c;
	struct attributes a;
	const char *name;
	size_t length, name_length;
	int why = 0, result;
	bool ok = false;

	if (path == NULL || handler == NULL) return false;
	list.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ERROR | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE
	    | (want & WANT_UID ? ATTR_CMN_OWNERID : 0) | (want & WANT_GID ? ATTR_CMN_GRPID : 0) | (want & WANT_MODE ? ATTR_CMN_ACCESSMASK : 0)
	    | (want & WANT_FLAGS ? ATTR_CMN_FLAGS : 0) | (want & WANT_DP_CLASS ? ATTR_CMN_DATA_PROTECT_FLAGS : 0)
	    | (want & WANT_ACL ? ATTR_CMN_EXTENDED_SECURITY : 0) | (want & WANT_FILE_ID ? ATTR_CMN_FILEID : 0);
	list.dirattr = ATTR_DIR_ENTRYCOUNT | ATTR_DIR_MOUNTSTATUS;
	list.fileattr = (want & WANT_LINKS ? ATTR_FILE_LINKCOUNT : 0) | (want & WANT_ALLOC ? ATTR_FILE_ALLOCSIZE : 0);

	_container_traverse_state_init(&s);
	if ((length = strlcpy(s.path, path, sizeof(s.path))) >= sizeof(s.path)) {
		why = EINVAL;
		goto done;
	}
	s.length = (uint16_t)length;
	if ((c = _container_traverse_continuation_create(&s)) == NULL) {
		why = ENOMEM;
		goto done;
	}
	if (!(traverse_flags & SKIP_ROOT)) {
		if ((c->fd = open(s.path, 0x208000 /* O_SYMLINK | O_EVTONLY */)) < 0) {
			why = errno;
			goto done;
		}
		if (fgetattrlist(c->fd, &list, c->buffer, BUFFER_SIZE, 0) != 0) {
			why = errno;
			goto done;
		}
		if (!parse(c->buffer, c->buffer + BUFFER_SIZE, &a)) {
			why = EMSGSIZE;
			goto done;
		}
		if (a.error) {
			why = (int)a.error;
			goto done;
		}
		close(c->fd);
		c->fd = -1;
		/* the name is the last component of the path */
		size_t end = length;
		while (end > 1 && s.path[end - 1] == '/') end--;
		if ((name = _container_traverse_get_last_path_component(s.path, end, &name_length)) == NULL) {
			why = EMSGSIZE;
			goto done;
		}
		result = call_handler(-1, traverse_flags, s.path, length, name, name_length, 0, &a, false, handler);
		if (a.type != VDIR || result != 1 || a.count == 0) {
			ok = true;
			goto done;
		}
	}
	while ((c = _container_traverse_continuation_pop(&s)) != NULL) {
		/* c is off the stack while its entry is handled: s.depth is its depth */
		bool descended = false;
		if (c->buffer == NULL && (c->buffer = _container_traverse_get_attr_buf(&s)) == NULL) {
			why = ENOMEM;
			goto lost;
		}
		while (!descended) {
			if (c->index == c->count) {
				if (c->fd < 0 && (c->fd = open(s.path, 0x108100 /* O_DIRECTORY | O_NOFOLLOW | O_EVTONLY */)) < 0) {
					why = errno;
					goto lost;
				}
				int n = getattrlistbulk(c->fd, &list, c->buffer, BUFFER_SIZE, 0);
				if (n < 0) {
					why = errno;
					goto lost;
				}
				if (n == 0) {
					if (leave && !((traverse_flags & SKIP_ROOT) && s.stack == NULL) && !leave(s.path)) {
						ok = true;
						goto lost;
					}
					_container_traverse_path_pop(&s);
					_container_traverse_continuation_free(&s, c);
					break;
				}
				c->count = (uint16_t)n;
				c->index = 0;
			}
			/* the record at `index` */
			char *record = c->buffer;
			for (int i = 0; i < c->index; i++) record += *(uint32_t *)record;
			if (c->seen < c->processed) {
				c->seen++;
				c->index++;
				continue;
			}
			if (!parse(record, c->buffer + BUFFER_SIZE, &a) || a.name == NULL) {
				why = EMSGSIZE;
				goto lost;
			}
			if (a.error) {
				why = (int)a.error;
				goto lost;
			}
			c->index++;
			c->seen++;
			c->processed++;
			if (!_container_traverse_path_push(&s, a.name, a.name_length)) {
				why = ENAMETOOLONG;
				goto lost;
			}
			bool stay = a.type == VDIR && (a.count == 0 || (a.mount_status & 3));
			result = call_handler(c->fd, traverse_flags, s.path, s.length, a.name, a.name_length, s.depth + 1u, &a,
			    want & WANT_PARENT_FD, handler);
			if (result == 2) {
				ok = true;
				goto lost;
			}
			if (a.type == VDIR && !stay && result == 1) {
				_container_traverse_continuation_push(&s, c);
				if (_container_traverse_continuation_create(&s) == NULL) {
					why = ENOMEM;
					goto done;
				}
				descended = true;
				continue;
			}
			if (a.type == VDIR && leave && !leave(s.path)) {
				ok = true;
				goto lost;
			}
			_container_traverse_path_pop(&s);
		}
	}
	ok = true;
	goto done;
lost:
	_container_traverse_continuation_free(&s, c);
done:
	_container_traverse_state_deinit(&s);
	if (!ok && error) *error = why;
	return ok;
}

/* ======== nodes ======== */

EXPORT node *
container_traverse_node_copy(const node *n)
{
	node *c;

	if (n == NULL || (c = malloc(sizeof(*c))) == NULL) return NULL;
	*c = *n;
	asprintf(&c->path, "%s", n->path);
	asprintf(&c->name, "%s", n->name);
	c->owns_path = c->owns_name = 1;
	c->parent_fd = n->parent_fd != -1 ? dup(n->parent_fd) : -1;
	return c;
}

EXPORT void
container_traverse_node_free(node *n)
{
	if (n == NULL) return;
	if (n->parent_fd != -1) close(n->parent_fd);
	if (n->owns_path) free(n->path);
	if (n->owns_name) free(n->name);
	free(n);
}

EXPORT unsigned long
container_traverse_node_get_optional_link_count(const node *n)
{
	if (n == NULL) return 0;
	if (n->links >= 0x10000) abort();
	return (uint16_t)n->links;
}

EXPORT char *
container_traverse_node_copy_unlocalized_description(const node *n)
{
	char *s = NULL;

	if (n == NULL) return strdup("<NULL>");
	asprintf(&s, "(%04u:0x%08llx:0x%08llx:0x%04lx:%02d:%04u:%04u:%04u:O%06o:%03d:%s%s%s:%s:%03d)[%s][%s]", n->count,
	    (unsigned long long)n->file_id, (unsigned long long)n->alloc_size, (unsigned long)n->flags, n->dp_class, n->uid, n->gid,
	    (unsigned)container_traverse_node_get_optional_link_count(n), n->mode, n->depth, n->type == VDIR ? "DIR" : "",
	    n->type == VREG ? "REG" : "", n->type == VLNK ? "LNK" : "", n->has_acl ? " true" : "false", n->parent_fd, n->name, n->path);
	return s;
}

/* a NULL node is a mistake of the caller; the answer is nothing */
#define GETTER(type, what, expression) EXPORT type container_traverse_node_##what(const node *n) { return n ? (expression) : 0; }
GETTER(unsigned, get_depth_from_origin, n->depth)
GETTER(uint64_t, get_optional_alloc_size, n->alloc_size)
GETTER(uint32_t, get_optional_dp_class, n->dp_class)
GETTER(uint64_t, get_optional_file_id, n->file_id)
GETTER(uint64_t, get_optional_flags, n->flags)
GETTER(uint32_t, get_optional_gid, n->gid)
GETTER(uint16_t, get_optional_mode, n->mode)
GETTER(int, get_optional_parent_fd, n->parent_fd)
GETTER(uint32_t, get_optional_uid, n->uid)
GETTER(uint32_t, get_subordinate_count, n->count)
GETTER(bool, is_directory, n->type == VDIR)
GETTER(bool, is_regular_file, n->type == VREG)
GETTER(bool, is_symlink, n->type == VLNK)
GETTER(bool, optional_has_acl, n->has_acl)

EXPORT const char *
container_traverse_node_get_name(const node *n, size_t *length)
{
	if (length) *length = n ? n->name_length : 0;
	return n ? n->name : NULL;
}

EXPORT const char *
container_traverse_node_get_path(const node *n, size_t *length)
{
	if (length) *length = n ? n->path_length : 0;
	return n ? n->path : NULL;
}
