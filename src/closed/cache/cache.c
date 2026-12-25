/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libcache: written from the behaviour of the library of macOS 26.7.2 (x86_64, decompiled).  Keys map to values;
 * a value is shared by the keys that have it and may be retained by callers; it is released when no key has it and
 * nobody retains it.  Unretained values are purgeable.  The count and cost hints and memory pressure evict keys.
 * Apple's picks what to evict with an adaptive (recency and frequency) policy; this one evicts the least recently used.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dispatch/dispatch.h>
#include <malloc/malloc.h>
#include <os/lock.h>

uint64_t os_simple_hash(const void *, size_t);
uint64_t os_simple_hash_string(const char *);

typedef uintptr_t (*hash_cb)(void *, void *);
typedef bool (*equal_cb)(void *, void *, void *);
typedef void (*retain_key_cb)(void *, void **, void *);
typedef void (*value_cb)(void *, void *);
typedef bool (*bool_cb)(void *, void *);

struct cache_attributes {
	uint32_t version;
	hash_cb key_hash;
	equal_cb key_equal;
	retain_key_cb key_retain;
	value_cb key_release, value_release, value_purgeable;
	bool_cb value_nonpurgeable;
	void *user_data;
	value_cb value_retain;		/* since version 2 */
};

struct value {
	struct value *next;
	void *value;
	size_t cost;
	uint32_t keys, retains;
};

struct entry {
	struct entry *next;		/* hash chain */
	struct entry *newer, *older;
	void *key;
	uintptr_t hash;
	struct value *value;
	uint8_t accesses;
};

struct cache {
	_Atomic int refs;
	struct cache *next;
	struct cache_attributes a;
	char *name;
	os_unfair_lock lock;
	struct entry **keys;
	struct value **values;
	size_t buckets, nkeys, nvalues, cost, ghosts;
	struct entry *newest, *oldest;
	size_t count_limit, count_hint, cost_limit, cost_hint, minimum;
	uint32_t lookups, hits;
	bool shrunk;
};
typedef struct cache cache_t;

/* ---- the callbacks ---- */

uintptr_t cache_key_hash_cb_cstring(void *key, void *ud) { (void)ud; return os_simple_hash_string(key); }
uintptr_t cache_key_hash_cb_integer(void *key, void *ud) { (void)ud; return os_simple_hash(&key, sizeof(key)); }
uintptr_t cache_hash_byte_string(const char *data, size_t n) { return os_simple_hash(data, n); }
bool cache_key_is_equal_cb_cstring(void *a, void *b, void *ud) { (void)ud; return strcmp(a, b) == 0; }
bool cache_key_is_equal_cb_integer(void *a, void *b, void *ud) { (void)ud; return a == b; }
void cache_release_cb_free(void *p, void *ud) { (void)ud; free(p); }
void cache_value_make_purgeable_cb(void *p, void *ud) { (void)ud; malloc_make_purgeable(p); }
bool cache_value_make_nonpurgeable_cb(void *p, void *ud) { (void)ud; return malloc_make_nonpurgeable(p) == 0; }

/* ---- the list of caches, for memory pressure ---- */

static os_unfair_lock all_lock;
static cache_t *all;
static dispatch_queue_t queue;
static bool pressure;

static void handle_pressure(unsigned long level);

static void
init_globals(void *unused)
{
	(void)unused;
	queue = dispatch_queue_create("com.apple.libcache.memorypressure", NULL);
	dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE, 0,
	    DISPATCH_MEMORYPRESSURE_NORMAL | DISPATCH_MEMORYPRESSURE_WARN | DISPATCH_MEMORYPRESSURE_CRITICAL, queue);
	if (s != NULL) {
		dispatch_source_set_event_handler(s, ^{ handle_pressure(dispatch_source_get_data(s)); });
		dispatch_resume(s);
	}
}

static void
globals(void)
{
	static dispatch_once_t once;

	dispatch_once_f(&once, NULL, init_globals);
}

/* ---- tables ---- */

static uintptr_t value_hash(void *v) { return os_simple_hash(&v, sizeof(v)); }

static struct value *
value_find(cache_t *c, void *v)
{
	struct value *x = c->values[value_hash(v) % c->buckets];

	while (x != NULL && x->value != v)
		x = x->next;
	return x;
}

static struct entry *
entry_find(cache_t *c, void *key)
{
	uintptr_t h = c->a.key_hash(key, c->a.user_data);
	struct entry *e = c->keys[h % c->buckets];

	while (e != NULL && (e->hash != h || !c->a.key_equal(e->key, key, c->a.user_data)))
		e = e->next;
	return e;
}

static void
grow(cache_t *c)
{
	size_t n = c->buckets * 2 + 1;
	struct entry **k = calloc(n, sizeof(*k));
	struct value **v = calloc(n, sizeof(*v));

	if (k == NULL || v == NULL) {
		free(k);
		free(v);
		return;
	}
	for (size_t i = 0; i < c->buckets; i++) {
		for (struct entry *e = c->keys[i], *next; e != NULL; e = next) {
			next = e->next;
			e->next = k[e->hash % n];
			k[e->hash % n] = e;
		}
		for (struct value *x = c->values[i], *next; x != NULL; x = next) {
			next = x->next;
			size_t j = value_hash(x->value) % n;
			x->next = v[j];
			v[j] = x;
		}
	}
	free(c->keys);
	free(c->values);
	c->keys = k;
	c->values = v;
	c->buckets = n;
}

static void
unlist(cache_t *c, struct entry *e)
{
	*(e->newer != NULL ? &e->newer->older : &c->newest) = e->older;
	*(e->older != NULL ? &e->older->newer : &c->oldest) = e->newer;
}

static void
touch(cache_t *c, struct entry *e)
{
	e->newer = NULL;
	e->older = c->newest;
	*(c->newest != NULL ? &c->newest->newer : &c->oldest) = e;
	c->newest = e;
}

/* An entry without a value is the ghost of an evicted key: the key is kept, a get finds nothing. */
/* no key and no retain: the value goes */
static void
value_drop_if_unused(cache_t *c, struct value *x)
{
	if (x->keys != 0 || x->retains != 0)
		return;
	struct value **p = &c->values[value_hash(x->value) % c->buckets];
	while (*p != x)
		p = &(*p)->next;
	*p = x->next;
	c->nvalues--;
	c->cost -= x->cost;
	if (c->a.value_release != NULL)
		c->a.value_release(x->value, c->a.user_data);
	free(x);
}

static void
entry_remove(cache_t *c, struct entry *e)
{
	struct entry **p = &c->keys[e->hash % c->buckets];

	while (*p != e)
		p = &(*p)->next;
	*p = e->next;
	unlist(c, e);
	c->nkeys--;
	if (e->value != NULL) {
		e->value->keys--;
		value_drop_if_unused(c, e->value);
	} else {
		c->ghosts--;
	}
	if (c->a.key_release != NULL)
		c->a.key_release(e->key, c->a.user_data);
	free(e);
}

static void
evict(cache_t *c, struct entry *e)
{
	struct value *x = e->value;

	e->value = NULL;
	c->ghosts++;
	x->keys--;
	value_drop_if_unused(c, x);
}

/* evicts values over the hints, then forgets the oldest ghosts: no more of them than of live keys or of the limit */
static void
enforce(cache_t *c)
{
	for (struct entry *e = c->oldest; e != NULL; e = e->newer) {
		if (!((c->count_limit != SIZE_MAX && c->nvalues > c->count_limit) ||
		    (c->cost_limit != 0 && c->cost > c->cost_limit)))
			break;
		/* (a retained value stays in memory: taking its key away would free nothing) */
		if (e->value != NULL && e->value->retains == 0)
			evict(c, e);
	}
	for (struct entry *e = c->oldest, *next; e != NULL; e = next) {
		if (c->ghosts <= c->nkeys - c->ghosts && c->ghosts <= c->count_limit)
			break;
		next = e->newer;
		if (e->value == NULL)
			entry_remove(c, e);
	}
}

/* ---- the calls ---- */

int
cache_create(const char *name, const struct cache_attributes *attrs, cache_t **out)
{
	if (name == NULL || attrs == NULL || out == NULL)
		return EINVAL;
	cache_t *c = calloc(1, sizeof(*c));
	if (c == NULL)
		return ENOMEM;
	c->buckets = 31;
	c->name = strdup(name);
	c->keys = calloc(c->buckets, sizeof(*c->keys));
	c->values = calloc(c->buckets, sizeof(*c->values));
	if (c->name == NULL || c->keys == NULL || c->values == NULL) {
		free(c->name);
		free(c->keys);
		free(c->values);
		free(c);
		return ENOMEM;
	}
	memcpy(&c->a, attrs, offsetof(struct cache_attributes, value_retain));
	if (attrs->version >= 2)
		c->a.value_retain = attrs->value_retain;
	if (c->a.key_hash == NULL)
		c->a.key_hash = cache_key_hash_cb_integer;
	if (c->a.key_equal == NULL)
		c->a.key_equal = cache_key_is_equal_cb_integer;
	c->count_limit = SIZE_MAX;
	c->refs = 1;
	globals();
	os_unfair_lock_lock(&all_lock);
	c->next = all;
	all = c;
	os_unfair_lock_unlock(&all_lock);
	*out = c;
	return 0;
}

void cache_release(cache_t *);

void
cache_retain(cache_t *c)
{
	c->refs++;
}

void
cache_release(cache_t *c)
{
	if (--c->refs > 0)
		return;
	os_unfair_lock_lock(&all_lock);
	cache_t **p = &all;
	while (*p != c)
		p = &(*p)->next;
	*p = c->next;
	os_unfair_lock_unlock(&all_lock);
	/* the keys that have a value, then the ghosts */
	for (struct entry *e = c->oldest, *next; e != NULL; e = next) {
		next = e->newer;
		if (e->value != NULL)
			entry_remove(c, e);
	}
	while (c->oldest != NULL)
		entry_remove(c, c->oldest);
	free(c->name);
	free(c->keys);
	free(c->values);
	free(c);
}

int
cache_destroy(cache_t *c)
{
	if (c == NULL)
		return EINVAL;
	cache_release(c);
	return 0;
}

int
cache_set_and_retain(cache_t *c, void *key, void *value, size_t cost)
{
	if (c == NULL || key == NULL)
		return EINVAL;
	void *stored = key;
	if (c->a.key_retain != NULL) {
		c->a.key_retain(key, &stored, c->a.user_data);
		if (stored == NULL)
			return EINVAL;
	}
	os_unfair_lock_lock(&c->lock);
	if (c->nkeys >= c->buckets || c->nvalues >= c->buckets)
		grow(c);
	struct value *x = value_find(c, value);
	struct entry *e = entry_find(c, key);
	int r = 0;
	if (x == NULL && (x = calloc(1, sizeof(*x))) != NULL) {
		x->value = value;
		x->cost = cost;
		size_t i = value_hash(value) % c->buckets;
		x->next = c->values[i];
		c->values[i] = x;
		c->nvalues++;
		c->cost += cost;
		if (c->a.value_retain != NULL)
			c->a.value_retain(value, c->a.user_data);
	}
	if (x != NULL) {
		x->retains++;
		x->keys++;
	}
	/* (the old entry goes first, so a value set again under its key is not released in between) */
	if (x != NULL && e != NULL)
		entry_remove(c, e);
	if (x != NULL && (e = calloc(1, sizeof(*e))) != NULL) {
		e->key = stored;
		e->hash = c->a.key_hash(key, c->a.user_data);
		e->value = x;
		e->next = c->keys[e->hash % c->buckets];
		c->keys[e->hash % c->buckets] = e;
		c->nkeys++;
		touch(c, e);
		enforce(c);
	} else {
		r = ENOMEM;
		if (c->a.key_release != NULL)
			c->a.key_release(stored, c->a.user_data);
		if (x != NULL) {
			x->retains--;
			x->keys--;
			value_drop_if_unused(c, x);
		}
	}
	os_unfair_lock_unlock(&c->lock);
	return r;
}

/* the value of key, made usable again when nobody holds it; NULL: there is none (or it was purged) */
static struct value *
lookup(cache_t *c, void *key)
{
	c->lookups++;
	struct entry *e = entry_find(c, key);
	if (e == NULL || e->value == NULL)
		return NULL;
	if (e->accesses != 0xff)
		e->accesses++;
	struct value *x = e->value;
	if (x->retains == 0 && c->a.value_nonpurgeable != NULL && !c->a.value_nonpurgeable(x->value, c->a.user_data)) {
		entry_remove(c, e);
		return NULL;
	}
	c->hits++;
	unlist(c, e);
	touch(c, e);
	return x;
}

static void
unretained(cache_t *c, struct value *x)
{
	if (x->retains != 0)
		return;
	if (x->keys != 0 && c->a.value_purgeable != NULL)
		c->a.value_purgeable(x->value, c->a.user_data);
	value_drop_if_unused(c, x);
}

int
cache_get_and_retain(cache_t *c, void *key, void **value_out)
{
	if (c == NULL || key == NULL || value_out == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	struct value *x = lookup(c, key);
	*value_out = NULL;
	if (x != NULL) {
		x->retains++;
		*value_out = x->value;
	}
	os_unfair_lock_unlock(&c->lock);
	return x != NULL ? 0 : ENOENT;
}

/* (private) the value is given to the block under the lock, without a retain */
void
cache_get(cache_t *c, void *key, void (^block)(void *))
{
	if (c == NULL || key == NULL || block == NULL)
		return;
	os_unfair_lock_lock(&c->lock);
	struct value *x = lookup(c, key);
	if (x != NULL) {
		block(x->value);
		unretained(c, x);
	}
	os_unfair_lock_unlock(&c->lock);
}

int
cache_release_value(cache_t *c, void *value)
{
	if (c == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	struct value *x = value_find(c, value);
	int r = ENOENT;
	if (x != NULL) {
		if (x->retains == 0) {
			r = EOVERFLOW;
		} else {
			x->retains--;
			unretained(c, x);
			r = 0;
		}
	}
	os_unfair_lock_unlock(&c->lock);
	return r;
}

int
cache_remove(cache_t *c, void *key)
{
	if (c == NULL || key == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	struct entry *e = entry_find(c, key);
	if (e != NULL)
		entry_remove(c, e);
	os_unfair_lock_unlock(&c->lock);
	return e != NULL ? 0 : ENOENT;
}

int
cache_remove_all(cache_t *c)
{
	if (c == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	while (c->oldest != NULL)
		entry_remove(c, c->oldest);
	os_unfair_lock_unlock(&c->lock);
	return 0;
}

int
cache_remove_with_block(cache_t *c, bool (^block)(const void *, const void *))
{
	if (c == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	for (struct entry *e = c->oldest, *next; e != NULL; e = next) {
		next = e->newer;
		if (e->value != NULL && block(e->key, e->value->value))
			entry_remove(c, e);
	}
	os_unfair_lock_unlock(&c->lock);
	return 0;
}

int
cache_invoke(cache_t *c, void (*function)(void *, void *, void *), void *context)
{
	if (c == NULL || function == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	for (struct entry *e = c->oldest; e != NULL; e = e->newer)
		if (e->value != NULL)
			function(e->key, e->value->value, context);
	os_unfair_lock_unlock(&c->lock);
	return 0;
}

/* ---- hints and information ---- */

void
cache_set_count_hint(cache_t *c, uint32_t n)
{
	os_unfair_lock_lock(&c->lock);
	c->count_hint = n;
	c->count_limit = n != 0 ? n : SIZE_MAX;
	enforce(c);
	os_unfair_lock_unlock(&c->lock);
}

void
cache_set_cost_hint(cache_t *c, size_t n)
{
	os_unfair_lock_lock(&c->lock);
	c->cost_hint = c->cost_limit = n;
	enforce(c);
	os_unfair_lock_unlock(&c->lock);
}

uint32_t cache_get_count_hint(cache_t *c) { return (uint32_t)c->count_hint; }
size_t cache_get_cost_hint(cache_t *c) { return c->cost_hint; }
void cache_set_minimum_values_hint(cache_t *c, uint32_t n) { c->minimum = n; }
uint32_t cache_get_minimum_values_hint(cache_t *c) { return (uint32_t)c->minimum; }
const char *cache_get_name(cache_t *c) { return c->name; }

void
cache_set_name(cache_t *c, const char *name)
{
	free(c->name);
	c->name = strdup(name);
}

struct cache_info { uint32_t version, keys, values, lookups, unused[2]; size_t cost; };

void
cache_get_info(cache_t *c, struct cache_info *info)
{
	if (c == NULL || info == NULL)
		return;
	os_unfair_lock_lock(&c->lock);
	info->version = 1;
	info->keys = (uint32_t)c->nkeys;
	info->values = (uint32_t)c->nvalues;
	info->lookups = c->lookups;
	info->cost = c->cost;
	os_unfair_lock_unlock(&c->lock);
}

struct cache_key_info { uint8_t present, accesses; };

static void
key_info(cache_t *c, void *key, struct cache_key_info *info)
{
	struct entry *e = entry_find(c, key);

	info->present = e != NULL;
	info->accesses = e != NULL ? e->accesses : 0;
}

int
cache_get_info_for_key(cache_t *c, void *key, struct cache_key_info *info)
{
	if (c == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	key_info(c, key, info);
	os_unfair_lock_unlock(&c->lock);
	return 0;
}

int
cache_get_info_for_keys(cache_t *c, unsigned int n, void *const *keys, struct cache_key_info *info)
{
	if (c == NULL)
		return EINVAL;
	os_unfair_lock_lock(&c->lock);
	for (unsigned int i = 0; i < n; i++)
		key_info(c, keys[i], &info[i]);
	os_unfair_lock_unlock(&c->lock);
	return 0;
}

static void
print_stats(cache_t *c)
{
	printf("Hits: %u/%u (%2d%%)\n", c->hits, c->lookups, c->lookups != 0 ? (int)(c->hits * 100 / c->lookups) : 0);
	printf("Keys: %u (+%u) / %u ", (unsigned)c->nkeys, 0, (unsigned)c->buckets);
	printf("Values: %u (+%u) / %u\n", (unsigned)c->nvalues, 0, (unsigned)c->buckets);
}

void
cache_print_stats(cache_t *c)
{
	if (c == NULL)
		return;
	os_unfair_lock_lock(&c->lock);
	print_stats(c);
	os_unfair_lock_unlock(&c->lock);
}

void
cache_print(cache_t *c)
{
	if (c == NULL)
		return;
	os_unfair_lock_lock(&c->lock);
	print_stats(c);
	for (struct entry *e = c->newest; e != NULL; e = e->older)
		printf("    key: %p value: %p retain: %u entries: %u\n", e->key, e->value != NULL ? e->value->value : NULL,
		    e->value != NULL ? e->value->retains : 0, e->value != NULL ? e->value->keys : 0);
	putchar('\n');
	os_unfair_lock_unlock(&c->lock);
}

/* ---- memory pressure ---- */

/* a warning keeps what there is (at least the minimum) and lets the caches grow no more; critical empties them */
static void
handle_pressure(unsigned long level)
{
	pressure = level != DISPATCH_MEMORYPRESSURE_NORMAL;
	os_unfair_lock_lock(&all_lock);
	for (cache_t *c = all; c != NULL; c = c->next) {
		int refs = c->refs;
		/* (a cache on its way out is left alone) */
		while (refs > 0 && !__c11_atomic_compare_exchange_weak(&c->refs, &refs, refs + 1, __ATOMIC_SEQ_CST,
		    __ATOMIC_SEQ_CST))
			;
		if (refs <= 0)
			continue;
		dispatch_async(queue, ^{
			os_unfair_lock_lock(&c->lock);
			size_t limit = 0;
			if (level == DISPATCH_MEMORYPRESSURE_NORMAL) {
				limit = c->count_hint != 0 ? c->count_hint : SIZE_MAX;
			} else if (level != DISPATCH_MEMORYPRESSURE_CRITICAL) {
				limit = c->nvalues;
				if (c->minimum != 0 && limit < c->minimum)
					limit = c->minimum;
			}
			c->count_limit = limit;
			enforce(c);
			os_unfair_lock_unlock(&c->lock);
			cache_release(c);
		});
	}
	os_unfair_lock_unlock(&all_lock);
}

void
cache_simulate_memory_warning_event(unsigned long level)
{
	globals();
	dispatch_sync(queue, ^{ handle_pressure(level); });
	dispatch_sync(queue, ^{});
}
