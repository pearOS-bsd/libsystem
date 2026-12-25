/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libkeymgr: process-wide pointers by key number, each with a lock.  Written from the disassembly of the library of
 * macOS 26.7.2 (x86_64); no code of the keymgr project (GPL) is used.
 */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

struct node {
	struct node *next;
	unsigned int key;
	uint8_t processwide, lockmode;
	uint16_t lock_count;
	void *pointer;
	pthread_mutex_t lock;
};

static struct node *_Atomic nodes;

const double keymgrVersionNumber = 31.0;
const char keymgrVersionString[] = "@(#)PROGRAM:keymgr  PROJECT:keymgr-31 (pearOS)\n";

static struct node *
find(unsigned int key)
{
	struct node *n = __c11_atomic_load(&nodes, __ATOMIC_SEQ_CST);

	while (n != NULL && n->key != key)
		n = n->next;
	return n != NULL && n->processwide == 1 ? n : NULL;
}

static int
mutex_init(pthread_mutex_t *m, int type)
{
	pthread_mutexattr_t a;
	int r = pthread_mutexattr_init(&a);

	if (r != 0)
		return r;
	pthread_mutexattr_settype(&a, type);
	r = pthread_mutex_init(m, &a);
	pthread_mutexattr_destroy(&a);
	return r;
}

static int
find_or_create(unsigned int key, struct node **out)
{
	struct node *new = NULL;

	for (;;) {
		struct node *head = __c11_atomic_load(&nodes, __ATOMIC_SEQ_CST), *n = head;

		while (n != NULL && n->key != key)
			n = n->next;
		if (n != NULL) {
			if (new != NULL) {
				pthread_mutex_destroy(&new->lock);
				free(new);
			}
			if (n->processwide != 1)
				return EINVAL;
			*out = n;
			return 0;
		}
		if (new == NULL) {
			if ((new = calloc(1, sizeof(*new))) == NULL)
				return ENOMEM;
			int r = mutex_init(&new->lock, PTHREAD_MUTEX_ERRORCHECK);
			if (r != 0) {
				free(new);
				return r;
			}
			new->key = key;
			new->processwide = 1;
		}
		new->next = head;
		if (__c11_atomic_compare_exchange_strong(&nodes, &head, new, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
			*out = new;
			return 0;
		}
	}
}

void
__keymgr_initializer(void)
{
}

void
__keymgr_dwarf2_register_sections(void)
{
}

int
_keymgr_get_and_lock_processwide_ptr_2(unsigned int key, void **result)
{
	struct node *n;
	int r = find_or_create(key, &n);

	if (r == 0 && (r = pthread_mutex_lock(&n->lock)) == 0) {
		n->lock_count++;
		*result = n->pointer;
	}
	return r;
}

void *
_keymgr_get_and_lock_processwide_ptr(unsigned int key)
{
	void *p = NULL;

	_keymgr_get_and_lock_processwide_ptr_2(key, &p);
	return p;
}

int
_keymgr_set_and_unlock_processwide_ptr(unsigned int key, void *pointer)
{
	struct node *n;
	int r = find_or_create(key, &n);

	if (r != 0)
		return r;
	n->pointer = pointer;
	n->lock_count--;
	if ((r = pthread_mutex_unlock(&n->lock)) != 0)
		n->lock_count++;
	return r;
}

int
_keymgr_unlock_processwide_ptr(unsigned int key)
{
	struct node *n = find(key);

	if (n == NULL)
		return EINVAL;
	n->lock_count--;
	int r = pthread_mutex_unlock(&n->lock);
	if (r != 0)
		n->lock_count++;
	return r;
}

/* mode 1: a recursive lock, any other: an error checking one */
int
_keymgr_set_lockmode_processwide_ptr(unsigned int key, unsigned int mode)
{
	struct node *n;
	int r = find_or_create(key, &n);

	if (r != 0 || mode == n->lockmode)
		return r;
	pthread_mutexattr_t a;
	if ((r = pthread_mutexattr_init(&a)) != 0)
		return r;
	pthread_mutexattr_settype(&a, mode == 1 ? PTHREAD_MUTEX_RECURSIVE : PTHREAD_MUTEX_ERRORCHECK);
	if ((r = pthread_mutex_destroy(&n->lock)) == 0 && (r = pthread_mutex_init(&n->lock, &a)) == 0)
		n->lockmode = (uint8_t)mode;
	pthread_mutexattr_destroy(&a);
	return r;
}

int
_keymgr_get_lockmode_processwide_ptr(unsigned int key)
{
	struct node *n = find(key);

	return n != NULL ? n->lockmode : 0;
}

int
_keymgr_get_lock_count_processwide_ptr(unsigned int key)
{
	struct node *n = find(key);

	return n != NULL ? n->lock_count : 0;
}
