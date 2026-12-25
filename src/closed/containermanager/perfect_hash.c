/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * container_perfect_hash_*: a (minimal) perfect hash of 64-bit keys, written from the behaviour of libsystem_containermanager of macOS 26.7.2; the
 * bytes of a hash made by one library are read by the other.
 * Header (0x30 bytes): "PHsh", u8 version 1, u8 external, u8 flags (1 minimal, 2 mixed keys), u8 (rank factor << 5 | width of a rank),
 * u32 count, u32 0, u64 seed[3], u64 size.  Then 2 bits of g per vertex (first vertex in the most significant bits), then, when minimal, the
 * number of unused vertices (g == 3) up to the end of each block of 64 << factor vertices but the last.
 * The keys are the edges of a 3-partite hypergraph of about 1.25 vertices a key (Botelho, Pagh, Ziviani).
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define EXPORT __attribute__((visibility("default")))
#define MINIMAL 1
#define MIXED 2

struct phash {
	uint8_t magic[4], version, external, flags, rank;
	uint32_t count, pad;
	uint64_t seed[3], size, data[];
};

static uint64_t
rot(uint64_t x, unsigned n)
{
	return x << n | x >> (64 - n);
}

/* SpookyHash's ShortEnd for one 8-byte key */
static uint64_t
mix(uint64_t key, uint64_t seed)
{
	uint64_t h0 = seed, h1 = seed, h2 = key + 0xdeadbeefdeadbeefULL, h3 = 0xe6adbeefdeadbeefULL;
#define STEP(a, b, n) do { a ^= b; b = rot(b, n); a += b; } while (0)
	STEP(h3, h2, 15); STEP(h0, h3, 52); STEP(h1, h0, 26); STEP(h2, h1, 51); STEP(h3, h2, 28); STEP(h0, h3, 9);
	STEP(h1, h0, 47); STEP(h2, h1, 54); STEP(h3, h2, 32); STEP(h0, h3, 25); STEP(h1, h0, 63);
#undef STEP
	return h0;
}

static uint32_t
vertex_count(uint32_t n)
{
	uint64_t v = (uint64_t)n + ((uint64_t)n + 3) / 4;

	return (uint32_t)(v % 3 ? v / 3 * 3 + 3 : v);
}

static void
vertices(const struct phash *h, uint64_t key, uint32_t m, uint32_t v[3])
{
	for (int i = 0; i < 3; i++) {
		uint64_t x = h->flags & MIXED ? mix(key, h->seed[i]) : key ^ h->seed[i];

		v[i] = (uint32_t)(x % (m / 3)) + (uint32_t)i * (m / 3);
	}
}

static unsigned
g_get(const uint64_t *g, uint32_t v)
{
	return g[v / 32] >> (62 - v % 32 * 2) & 3;
}

/* unused vertices in the first `n` of a word */
static unsigned
unused(uint64_t word, unsigned n)
{
	uint64_t x = word & word >> 1 & 0x5555555555555555ULL;

	return n ? (unsigned)__builtin_popcountll(x >> (64 - 2 * n)) : 0;
}

/* `width` bits at position index * width, the first in the most significant bit of the first word */
static uint64_t
rank_get(const uint64_t *r, uint64_t index, unsigned width)
{
	uint64_t bit = index * width, x;
	unsigned at = bit % 64;

	x = r[bit / 64] << at;
	if (at + width > 64)
		x |= r[bit / 64 + 1] >> (64 - at);
	return x >> (64 - width);
}

static void
rank_set(uint64_t *r, uint64_t index, unsigned width, uint64_t value)
{
	for (unsigned i = 0; i < width; i++) {
		uint64_t bit = index * width + i, one = 1ULL << (63 - bit % 64);

		if (value >> (width - 1 - i) & 1)
			r[bit / 64] |= one;
		else
			r[bit / 64] &= ~one;
	}
}

struct edge { uint32_t key, v[3]; };

/* peels the edges that have a vertex of their own to the end; what stays (returned) is a core */
static uint32_t
peel(struct edge *e, uint32_t n, uint8_t *degree)
{
	bool changed;

	do {
		changed = false;
		for (uint32_t i = 0; i < n;) {
			if (degree[e[i].v[0]] != 1 && degree[e[i].v[1]] != 1 && degree[e[i].v[2]] != 1) {
				i++;
				continue;
			}
			for (int k = 0; k < 3; k++)
				degree[e[i].v[k]]--;
			struct edge t = e[i];
			e[i] = e[--n];
			e[n] = t;
			changed = true;
		}
	} while (changed);
	return n;
}

static int
by_key(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

static bool
has_duplicates(const uint64_t *keys, uint32_t n)
{
	uint64_t *s = malloc((size_t)n * sizeof(*s));
	bool found = s == NULL;

	if (s != NULL) {
		memcpy(s, keys, (size_t)n * sizeof(*s));
		qsort(s, n, sizeof(*s), by_key);
		for (uint32_t i = 1; i < n && !found; i++)
			found = s[i - 1] == s[i];
		free(s);
	}
	return found;
}

/* kind: 0 as 3; 1 not minimal; 2, 3, 4 minimal with ranks of 64, 128, 256 vertices */
EXPORT void *
container_perfect_hash_create(const uint64_t *keys, uint32_t count, uint64_t kind)
{
	if (kind == 0)
		kind = 3;
	else if (kind > 4)
		kind = 4;
	if (count < 3)
		return NULL;
	uint32_t m = vertex_count(count);
	if (m < count)
		return NULL;
	uint64_t bits = (uint64_t)m * 2;
	uint32_t words = (uint32_t)((bits + 63) / 64);
	if (kind >= 3 && bits <= 64)
		kind = 2;
	else if (bits <= 128 && kind > 3)
		kind = 3;
	bool minimal = kind >= 2;
	unsigned factor = minimal ? (unsigned)kind - 2 : 0;
	uint32_t ranks = minimal ? (words - 1) >> factor : 0;
	unsigned width = m != count ? 32 - (unsigned)__builtin_clz(m - count) : 1;
	uint32_t rank_bits = width * ranks;
	size_t size = 0x30 + (size_t)words * 8 + ((size_t)rank_bits + 63) / 64 * 8;

	struct phash *h = calloc(1, size);
	struct edge *e = calloc(count, sizeof(*e));
	uint8_t *degree = calloc(m, 1);
	if (h == NULL || e == NULL || degree == NULL)
		goto fail;
	memcpy(h->magic, "PHsh", 4);
	h->version = 1;
	h->flags = MIXED | (minimal ? MINIMAL : 0);
	h->rank = (uint8_t)(factor << 5 | (width & 0x1f));
	h->count = count;
	h->size = size;
	for (;;) {
		bool full = false;

		memset(degree, 0, m);
		arc4random_buf(h->seed, sizeof(h->seed));
		for (uint32_t i = 0; i < count && !full; i++) {
			e[i].key = i;
			vertices(h, keys[i], m, e[i].v);
			for (int k = 0; k < 3; k++)
				full |= ++degree[e[i].v[k]] == 0xff;
		}
		if (full)
			continue;
		if (peel(e, count, degree) == 0)
			break;
		if (has_duplicates(keys, count))
			goto fail;
	}

	/* the edges in the reverse order of the peeling: each has a vertex no earlier edge set (degree is now the visited mark) */
	memset(h->data, 0xff, (size_t)words * 8);
	for (uint32_t i = 0; i < count; i++) {
		const uint32_t *v = e[i].v;
		int k = !degree[v[0]] ? 0 : !degree[v[1]] ? 1 : 2;
		unsigned sum = g_get(h->data, v[0]) + g_get(h->data, v[1]) + g_get(h->data, v[2]);
		uint64_t value = (9 + (unsigned)k - sum) % 3;

		h->data[v[k] / 32] &= ~(3ULL << (62 - v[k] % 32 * 2)) | value << (62 - v[k] % 32 * 2);
		degree[v[0]] = degree[v[1]] = degree[v[2]] = 1;
	}
	if (minimal) {
		uint32_t total = 0, entry = 0;

		for (uint32_t w = 0; w < words; w += 1u << factor) {
			for (uint32_t j = 0; j < 1u << factor && w + j < words; j++)
				total += unused(h->data[w + j], 32);
			if (entry < ranks)
				rank_set(h->data + words, entry++, width, total);
		}
	}
	free(e);
	free(degree);
	return h;
fail:
	free(h);
	free(e);
	free(degree);
	return NULL;
}

EXPORT uint32_t
container_perfect_hash_index_of(const struct phash *h, uint64_t key)
{
	uint32_t m = vertex_count(h->count), v[3];
	unsigned g[3], sum, k;

	vertices(h, key, m, v);
	for (int i = 0; i < 3; i++)
		g[i] = g_get(h->data, v[i]);
	sum = g[0] + g[1] + g[2];
	if (sum > 8)
		return UINT32_MAX;
	k = sum % 3;
	if (g[k] == 3)
		return UINT32_MAX;
	uint32_t index = v[k];
	if (index >= m)
		abort();
	if (!(h->flags & MINIMAL))
		return index;
	unsigned factor = h->rank >> 5 & 3, width = h->rank & 0x1f;
	if (factor == 3)
		abort();
	uint32_t word = index / 32, block = word >> factor, before = 0;
	for (uint32_t w = block << factor; w < word; w++)
		before += unused(h->data[w], 32);
	before += unused(h->data[word], index % 32);
	if (block != 0 && width != 0) {
		uint32_t words = (uint32_t)(((uint64_t)m * 2 + 63) / 64);

		before += (uint32_t)rank_get(h->data + words, block - 1, width);
	}
	index -= before;
	if (index >= h->count)
		abort();
	return index;
}

EXPORT uint32_t container_perfect_hash_count(const struct phash *h) { return h->count; }

EXPORT uint32_t
container_perfect_hash_num_indexes(const struct phash *h)
{
	return h->flags & MINIMAL ? h->count : vertex_count(h->count);
}

EXPORT void
container_perfect_hash_destroy(struct phash *h)
{
	if (h != NULL && !h->external)
		free(h);
}

EXPORT size_t
container_perfect_hash_copyout_external_bytes(const struct phash *h, void *buffer, size_t size)
{
	if (buffer != NULL && h->size <= size) {
		memcpy(buffer, h, h->size);
		((struct phash *)buffer)->external = 1;
	}
	return h->size;
}

EXPORT void *
container_perfect_hash_create_from_external_bytes(const void *bytes, size_t size, int no_copy)
{
	struct phash *h;

	if (no_copy)
		return (void *)bytes;
	if ((h = calloc(1, size)) == NULL)
		return NULL;
	memcpy(h, bytes, size);
	h->external = 0;
	return h;
}
