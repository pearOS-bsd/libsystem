/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The ASCII Patricia trie of libsystem_networkextension (ne_trie_*), from the library of macOS 26.7.2.  The table is one
 * block of memory (optionally a shared file): extra bytes, nodes, child maps, key and leaf bytes.
 */
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ne.h"

#define TRIE_MAGIC	0x5061747269636961ULL	/* "Patricia" */
#define TRIE_VERSION	2
#define NONE		0xffff
#define TERMINAL	0x8000
#define CHILDREN	96			/* characters 0x20 to 0x7f */
#define MAX_SIZE	0x100000

struct node {
	uint16_t start;		/* of its part of the key, in the bytes */
	uint16_t length;	/* 15 bits, and TERMINAL: a key ends here */
	uint16_t map;		/* child map */
	uint16_t data;		/* leaf data, in the bytes */
	uint16_t data_length;
};

typedef struct {
	uint64_t magic, version;
	struct node *nodes;
	uint16_t *maps;
	char *bytes;
	char *memory;
	uint16_t max_nodes, max_maps, max_bytes, used_nodes, used_maps, used_bytes, root;
	uint64_t size, nodes_size, maps_size, bytes_size;
	bool mapped;
	double stamp;
} ne_trie_t;
_Static_assert(sizeof(ne_trie_t) == 0x70, "size of the trie header");

static struct node *
new_node(ne_trie_t *t)
{
	struct node *n = &t->nodes[t->used_nodes++];
	n->map = NONE;
	return n;
}

bool
ne_trie_init(ne_trie_t *t, size_t prefixes, size_t leaves, size_t bytes, int fd, double stamp, size_t extra)
{
	if (t == NULL)
		return false;
	memset(t, 0, sizeof(*t));
	if (prefixes == 0 || leaves == 0 || bytes == 0)
		return false;
	size_t nodes = prefixes + leaves + 1, maps = prefixes + 1;
	if (nodes == 0 || leaves + prefixes < prefixes || maps == 0 || bytes > 0xffff || (nodes | maps) > 0xffff)
		return false;
	size_t nodes_size = nodes * sizeof(struct node), maps_size = maps * CHILDREN * 2;
	size_t size = nodes_size + maps_size + bytes;
	if (size > MAX_SIZE || size + extra < size)
		return false;
	size += extra;
	char *base;
	if (fd < 0) {
		if ((t->memory = malloc(size)) == NULL)
			return false;
		base = t->memory;
	} else {
		int total = (int)size + (int)sizeof(*t);
		if (ftruncate(fd, total) != 0)
			return false;
		void *m = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (m == MAP_FAILED)
			return false;
		t->memory = m;
		t->mapped = true;
		base = t->memory + sizeof(*t);
	}
	t->magic = TRIE_MAGIC;
	t->version = TRIE_VERSION;
	t->stamp = stamp;
	t->size = size;
	t->nodes_size = nodes_size;
	t->maps_size = maps_size;
	t->bytes_size = bytes;
	t->max_nodes = nodes;
	t->max_maps = maps;
	t->max_bytes = bytes;
	t->nodes = (struct node *)(base + extra);
	memset(t->nodes, 0, nodes_size);
	t->maps = (uint16_t *)((char *)t->nodes + nodes_size);
	memset(t->maps, 0xff, maps_size);
	t->bytes = (char *)t->maps + maps_size;
	memset(t->bytes, 0, bytes);
	/* the root: an empty node */
	t->root = t->used_nodes < t->max_nodes ? (uint16_t)(new_node(t) - t->nodes) : NONE;
	return true;
}

static void
set_child(ne_trie_t *t, uint16_t map, int c, uint16_t child)
{
	if (c >= 0x20)
		t->maps[map * CHILDREN + c - 0x20] = child;
}

/* leaf data goes after the keys; data that does not fit is recorded at NONE */
static void
set_data(ne_trie_t *t, struct node *n, const void *data, size_t length)
{
	memcpy(t->bytes + t->used_bytes, data, length);
	uint16_t at = NONE;
	if (length + t->used_bytes <= t->max_bytes) {
		at = t->used_bytes;
		t->used_bytes += length;
	}
	n->data = at;
	n->data_length = length;
}

/* a new map for a node, or false when the table is full */
static bool
add_map(ne_trie_t *t, struct node *n)
{
	if (t->used_maps >= t->max_maps) {
		n->map = NONE;
		return false;
	}
	n->map = t->used_maps++;
	return true;
}

uint16_t
ne_trie_insert(ne_trie_t *t, const char *key, size_t length, const void *data, size_t data_length, int reversed)
{
	if (length == 0 || key == NULL || t->memory == NULL || length > 0xffff ||
	    length + t->used_bytes > t->max_bytes)
		return NONE;
	for (size_t i = 0; i < length; i++)
		if ((signed char)key[i] < 0)
			return NONE;
	for (size_t i = 0; i < length; i++)
		t->bytes[t->used_bytes + i] = key[reversed ? length - 1 - i : i];

	uint16_t cur = t->root, parent = cur, attach = NONE, at = t->used_bytes, end = at + length, left = length;
	while (cur != NONE) {
		struct node *n = &t->nodes[cur];
		unsigned start = n->start, stop = start + (n->length & 0x7fff), i = start;
		if ((uint16_t)start < (uint16_t)stop && at < end)
			while (t->bytes[i] == t->bytes[at]) {
				i++;
				at++;
				if (i >= (stop & 0xffff) || at >= end)
					break;
			}
		left = end - at;
		attach = cur;
		if ((uint16_t)i < stop) {	/* split: a new node takes what matched */
			if (t->used_nodes >= t->max_nodes)
				return NONE;
			uint16_t s = t->used_nodes;
			struct node *top = new_node(t);
			top->start = start;
			top->length = (top->length & TERMINAL) | ((i - n->start) & 0x7fff);
			if (left == 0) {
				top->length |= TERMINAL;
				if (data != NULL && data_length != 0)
					set_data(t, top, data, data_length);
			}
			if (!add_map(t, top))
				return NONE;
			set_child(t, top->map, (signed char)t->bytes[(uint16_t)i], cur);
			set_child(t, t->nodes[parent].map, (signed char)t->bytes[top->start], s);
			n->start = i;
			n->length = (n->length & TERMINAL) | ((n->length - top->length) & 0x7fff);
			attach = s;
		}
		if (left == 0)
			return attach;
		n = &t->nodes[attach];
		if (n->map == NONE || (signed char)t->bytes[at] < 0x20)
			break;
		uint16_t next = t->maps[n->map * CHILDREN + t->bytes[at] - 0x20];
		if (next == NONE)
			break;
		parent = attach;
		cur = next;
	}

	/* a new leaf under "attach" */
	if (t->used_nodes >= t->max_nodes)
		return NONE;
	uint16_t l = t->used_nodes;
	struct node *leaf = new_node(t);
	if ((unsigned)left + t->used_bytes > t->max_bytes) {
		leaf->start = NONE;
		return NONE;
	}
	if (t->used_bytes != at)
		memmove(t->bytes + t->used_bytes, t->bytes + at, left);
	leaf->start = t->used_bytes;
	t->used_bytes += left;
	if (leaf->start == NONE)
		return NONE;
	leaf->length = (leaf->length & TERMINAL) | (left & 0x7fff) | TERMINAL;
	if (data != NULL && data_length != 0)
		set_data(t, leaf, data, data_length);
	if (attach == NONE)
		return l;
	struct node *p = &t->nodes[attach];
	if (p->map == NONE && !add_map(t, p))
		return NONE;
	set_child(t, p->map, (signed char)t->bytes[leaf->start], l);
	return l;
}

uint16_t
ne_trie_search(ne_trie_t *t, const char *key, size_t length, const char **data, size_t *data_length, int reversed,
    int partial_allowed, int delimiter, int *high_ascii, bool (*accept)(const char *, size_t))
{
	if (length == 0 || key == NULL || t->memory == NULL)
		return NONE;
	int pos = reversed ? (int)length - 1 : 0, len = (short)length;
	uint16_t cur = t->root, partial = NONE;

	while (cur != NONE) {
		struct node *n = &t->nodes[cur];
		unsigned start = n->start, stop = start + (n->length & 0x7fff);
		bool mismatch = false;
		if (!reversed) {
			if ((uint16_t)start < (uint16_t)stop)
				while ((short)pos < (long)length && key[(short)pos] == t->bytes[start]) {
					start++;
					pos++;
					if (start == (stop & 0xffff))
						break;
				}
		} else if ((uint16_t)start < (uint16_t)stop && (short)pos >= 0) {
			for (;;) {
				if (key[(uint16_t)pos] != t->bytes[start]) {
					mismatch = true;
					break;
				}
				start++;
				int before = (short)pos--;
				if (start >= (stop & 0xffff) || before <= 0)
					break;
			}
		}
		if ((mismatch || (short)pos >= 0) && (short)pos < len && (signed char)key[(uint16_t)pos] < 0) {
			if (high_ascii != NULL)
				*high_ascii = 1;
			return NONE;
		}
		if ((uint16_t)start != (uint16_t)stop)
			break;

		int p = (short)pos;
		bool full = true;
		uint16_t candidate = partial;
		if (!reversed || p >= 0) {
			full = len == p;
			if (partial_allowed != 0 && !full && key[p] == (char)delimiter)
				candidate = cur;
		}
		if (n->length & TERMINAL) {
			const char *d = t->bytes + n->data;
			size_t dlen = n->data_length;
			bool ok = accept == NULL || accept(d, dlen);
			if (ok && full) {
				if (data != NULL && data_length != NULL) {
					*data = d;
					*data_length = dlen;
				}
				return cur;
			}
			if (ok)
				partial = candidate;
		}
		if (n->map == NONE || p < 0 || (signed char)key[p] < 0x20)
			break;
		cur = t->maps[n->map * CHILDREN + key[p] - 0x20];
	}

	if (partial != NONE) {
		if (data != NULL && data_length != NULL) {
			*data = t->bytes + t->nodes[partial].data;
			*data_length = t->nodes[partial].data_length;
		}
		return partial;
	}
	if (high_ascii == NULL)
		return NONE;
	if (reversed) {
		for (int p = (short)pos; p >= 0; p--)
			if ((signed char)key[p] < 0) {
				*high_ascii = 1;
				break;
			}
	} else {
		for (; (short)pos < len; pos++)
			if ((signed char)key[(short)pos] < 0) {
				*high_ascii = 1;
				break;
			}
	}
	return NONE;
}

bool
ne_trie_has_high_ascii(const char *s, int length)
{
	for (int i = 0; i < length; i++)
		if ((signed char)s[i] < 0)
			return true;
	return false;
}

/* writes the header into the shared file, which makes it a complete trie */
bool
ne_trie_save_to_file(ne_trie_t *t)
{
	if (t == NULL || !t->mapped)
		return false;
	memcpy(t->memory, t, sizeof(*t));
	msync(t->memory, t->size + sizeof(*t), MS_SYNC);
	return true;
}

bool
ne_trie_init_from_file(ne_trie_t *t, int fd, double *stamp)
{
	struct stat st;

	if (t == NULL || fd < 0 || fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(*t) || st.st_size > 0xffffffffLL)
		return false;
	char *m = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (m == MAP_FAILED)
		return false;
	memcpy(t, m, sizeof(*t));
	if (t->magic != TRIE_MAGIC || t->version != TRIE_VERSION || t->size + sizeof(*t) != (uint64_t)st.st_size ||
	    t->nodes_size + t->maps_size + t->bytes_size > t->size) {
		munmap(m, st.st_size);
		memset(t, 0, sizeof(*t));
		return false;
	}
	t->memory = m;
	t->nodes = (struct node *)(m + sizeof(*t));
	t->maps = (uint16_t *)((char *)t->nodes + t->nodes_size);
	t->bytes = (char *)t->maps + t->maps_size;
	if (stamp != NULL)
		*stamp = t->stamp;
	return true;
}

void
ne_trie_free(ne_trie_t *t)
{
	if (t == NULL || t->memory == NULL)
		return;
	if (t->mapped)
		munmap(t->memory, t->size + sizeof(*t));
	else
		free(t->memory);
	memset((char *)t + 8, 0, sizeof(*t) - 8);
}
