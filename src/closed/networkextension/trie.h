/* SPDX-License-Identifier: BSD-2-Clause */
/* The table of ne_trie_*, shared by trie.c and the tracker cache. */
#ifndef PEAR_NE_TRIE_H
#define PEAR_NE_TRIE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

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

bool ne_trie_init(ne_trie_t *, size_t, size_t, size_t, int, double, size_t);
uint16_t ne_trie_insert(ne_trie_t *, const char *, size_t, const void *, size_t, int);
uint16_t ne_trie_search(ne_trie_t *, const char *, size_t, const char **, size_t *, int, int, int, int *,
    bool (*)(const char *, size_t));
bool ne_trie_save_to_file(ne_trie_t *);
bool ne_trie_init_from_file(ne_trie_t *, int, double *);
void ne_trie_free(ne_trie_t *);
#endif
