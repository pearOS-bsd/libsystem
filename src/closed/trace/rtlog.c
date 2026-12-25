// SPDX-License-Identifier: BSD-2-Clause
// RTLog: lock free log ring buffers in shared memory for real time clients (ringbuffer.c, oslogbuffer.c, connection.c of 26.7.2).
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <os/lock.h>
#include "private.h"

struct ring {
	uint32_t count; uint32_t pad;		// segments, a power of two
	uint64_t size;				// of one segment
	uint32_t *widx;				// next segment number, shared
	uint32_t *head;				// per segment: number of the first segment of the message in it
	uint8_t *data;
};
struct ring_info { uint32_t count, pad; uint64_t size; };

EXPORT int RTLogRingBufferInit(struct ring *r, uint32_t *shared, uint32_t *head, void *data, uint32_t count, uint64_t size)
{
	assert(r && shared && head && data);
	if (!count || !size) { errno = EINVAL; return -1; }
	r->count = count; r->size = size; r->head = head; r->data = data; r->widx = shared + 4;
	memcpy(shared, r, 16);
	shared[4] = count + 1;
	*r->widx = r->count + 1;
	memset(head, 0, (size_t)count * 4);
	return 0;
}
EXPORT int RTLogRingBufferCreateManaged(struct ring *r, uint32_t *shared, uint32_t count, uint64_t size)
{
	assert(r && shared);
	if (!size || !count || (count & (count - 1))) { errno = EINVAL; return -1; }
	r->count = count; r->size = size; r->widx = shared; r->head = shared + 1;
	r->data = (uint8_t *)(((uintptr_t)shared + (size_t)count * 4 + 0xb) & ~7ull);
	*shared = count + 1;
	return 0;
}
EXPORT bool RTLogRingBufferJoinManaged(struct ring *r, const struct ring_info *info, void *shared)
{
	assert(r && info && shared);
	if (!info->count || !info->size || (info->count & (info->count - 1))) return false;
	r->count = info->count; r->pad = info->pad; r->size = info->size;
	r->widx = shared; r->head = (uint32_t *)shared + 1;
	r->data = (uint8_t *)(((uintptr_t)shared + (size_t)info->count * 4 + 0xb) & ~7ull);
	return true;
}
EXPORT uint32_t RTLogRingBufferGetSegmentCount(const struct ring *r) { return r->count; }
EXPORT uint64_t RTLogRingBufferGetSegmentSize(const struct ring *r) { return r->size; }
EXPORT uint64_t RTLogRingBufferDataSize(uint32_t count, uint64_t size) { return (((uint64_t)count * 4 + 0xb) & ~7ull) + (uint64_t)count * size; }

// the space handed to the callback: one piece, or two when it wraps
struct ring_space { uint8_t *first; uint64_t first_len; uint8_t *second; uint64_t second_len; };
EXPORT int RTLogRingBufferWriteWithCallback(struct ring *r, void (*cb)(struct ring_space *, void *), uint64_t len, void *ctx)
{
	assert(r && cb);
	if (r->count * r->size < len) { errno = ENOSPC; return -1; }
	uint32_t n = len != r->size ? (uint32_t)((len + r->size - 1) / r->size) : 1;
	uint32_t idx = __atomic_fetch_add(r->widx, n, __ATOMIC_SEQ_CST), at = (r->count - 1) & idx;
	struct ring_space s = { r->data + at * r->size, len, NULL, 0 };
	if (r->count < at + n) { s.first_len = r->size * (r->count - at); s.second = r->data; s.second_len = len - s.first_len; }
	for (uint32_t i = 1; i < n; i++) __atomic_store_n(&r->head[(r->count - 1) & (idx + i)], idx, __ATOMIC_RELAXED);
	cb(&s, ctx);
	__atomic_store_n(&r->head[(r->count - 1) & idx], idx, __ATOMIC_RELEASE);
	return 0;
}
struct gather { const struct iovec *iov; size_t n; };
static void write_iov(struct ring_space *s, void *ctx)
{
	struct gather *g = ctx;
	uint8_t *p = s->first; uint64_t room = s->first_len; bool wrapped = false;
	for (size_t i = 0; i < g->n; i++) {
		const uint8_t *src = g->iov[i].iov_base; size_t len = g->iov[i].iov_len;
		while (len) {
			if (!room) { if (wrapped || !s->second) return; p = s->second; room = s->second_len; wrapped = true; }
			size_t c = len < room ? len : room;
			memcpy(p, src, c); p += c; src += c; room -= c; len -= c;
		}
	}
}
EXPORT int RTLogRingBufferWriteMessage(struct ring *r, const struct iovec *iov, size_t n)
{
	struct gather g = { iov, n };
	uint64_t len = 0;
	for (size_t i = 0; i < n; i++) len += iov[i].iov_len;
	return RTLogRingBufferWriteWithCallback(r, write_iov, len, &g);
}
EXPORT int RTLogRingBufferWriteBuffer(struct ring *r, const void *p, size_t n)
{
	struct iovec v = { (void *)p, n };
	return RTLogRingBufferWriteMessage(r, &v, 1);
}

// reads the message at *pos, calls back with its pieces (number, data, length) and moves *pos on; *lost: segments overwritten
typedef void (*ring_read_cb)(uint32_t idx, const void *data, uint32_t len, void *ctx);
EXPORT bool RTLogRingBufferReadAt(struct ring *r, ring_read_cb cb, void *ctx, uint32_t *pos, int *lost)
{
	assert(r->count > 0);
	uint32_t w = __atomic_load_n(r->widx, __ATOMIC_ACQUIRE), behind = w - *pos, idx, head;
	if (behind <= r->count) {
		head = __atomic_load_n(&r->head[*pos & (r->count - 1)], __ATOMIC_ACQUIRE);
		*lost = 0;
		idx = *pos;
		if ((int)(head - idx) < 0) return false;		// not written yet
	} else {
		*lost = (int)(behind - r->count);
		idx = *pos = w - r->count;
		while ((head = __atomic_load_n(&r->head[(r->count - 1) & idx], __ATOMIC_ACQUIRE)) != *pos) {
			idx = ++*pos;
			if (idx == w) break;
		}
	}
	if (idx == w) return false;
	uint64_t len = r->size;
	uint8_t *p = r->data + ((r->count - 1) & idx) * r->size;
	*pos = idx + 1;
	uint32_t next = __atomic_load_n(&r->head[(r->count - 1) & *pos], __ATOMIC_ACQUIRE);
	while (head == next) {
		uint32_t q = *pos;
		if ((int)(q - w) >= 0) break;
		if (((r->count - 1) & q) == 0) { cb(idx, p, (uint32_t)len, ctx); p = r->data; len = 0; idx = q; }
		len += r->size;
		*pos = q + 1;
		next = __atomic_load_n(&r->head[(r->count - 1) & (q + 1)], __ATOMIC_ACQUIRE);
	}
	cb(idx, p, (uint32_t)len, ctx);
	return true;
}
EXPORT bool RTLogRingBufferIsDataAvailable(const struct ring *r, uint32_t pos) { return __atomic_load_n(r->widx, __ATOMIC_ACQUIRE) != pos; }

struct collect { uint8_t *buf; uint32_t at; uint64_t cap; };
static void collect(uint32_t idx, const void *p, uint32_t n, void *ctx)
{
	struct collect *c = ctx; (void)idx;
	uint64_t room = c->cap - c->at, m = n < room ? n : room;
	memcpy(c->buf + c->at, p, m); c->at += (uint32_t)m;
}
// every message from *pos up to what was written when called: copied into buffer, `lost` then `callback` for each
EXPORT bool RTLogRingBufferIterateFrom(struct ring *r, uint32_t *pos, void *ctx, void *buffer, uint64_t cap, void (*lost_cb)(void *, void *), bool (*callback)(void *, void *))
{
	assert(r && pos && buffer && callback);
	uint32_t from = *pos, end = *r->widx;
	for (;;) {
		struct collect c = { buffer, 0, cap };
		int lost = 0;
		if (!RTLogRingBufferReadAt(r, collect, &c, pos, &lost)) return false;
		if (lost && lost_cb) lost_cb(buffer, ctx);
		if (!callback(buffer, ctx)) return true;
		if ((int)(*pos - end) >= 0) return *pos != from;
	}
}
EXPORT bool RTLogRingBufferIterate(struct ring *r, void *ctx, void *buffer, uint64_t cap, void (*lost_cb)(void *, void *), bool (*callback)(void *, void *))
{
	uint32_t pos = *r->widx - r->count;
	return RTLogRingBufferIterateFrom(r, &pos, ctx, buffer, cap, lost_cb, callback);
}

// ---- the log buffer: a header with a catalog of up to 15 resources, then the resources
struct resource { uint32_t id, pad; uint64_t offset, size; };
struct rtbuffer { char marker[32]; uint16_t marker_len; uint64_t version, size, used, count; struct resource res[15]; };
_Static_assert(sizeof(struct rtbuffer) == 0x1b0, "header");
#define MARKER "[==========LOGBUFFER==========]"

EXPORT void RTLogBufferInitialize(struct rtbuffer *b, uint64_t size)
{
	assert(b);
	assert(size >= sizeof *b);
	strlcpy(b->marker, MARKER, sizeof b->marker);
	b->marker_len = 0x20; b->version = 5; b->size = size;
}
EXPORT int RTLogBufferCheckStatus(const struct rtbuffer *b)
{
	assert(b);
	if (b->marker_len != 0x20) return 2;
	if (strncmp(b->marker, MARKER, 0x1f) || b->version != 5) return 1;
	return b->count > 15 ? 3 : 0;
}
EXPORT struct rtbuffer *RTLogBufferGetHeader(struct rtbuffer *b) { assert(b); return RTLogBufferCheckStatus(b) ? NULL : b; }
static const struct resource *find(const struct rtbuffer *b, uint32_t id)
{
	if (RTLogBufferCheckStatus(b)) return NULL;
	for (uint64_t i = 0; i < b->count; i++) if (b->res[i].id == id) return &b->res[i];
	return NULL;
}
EXPORT void *RTLogBufferGetResource(struct rtbuffer *b, uint32_t id)
{
	assert(b);
	const struct resource *r = find(b, id);
	return r && r->offset <= b->size ? (uint8_t *)b + r->offset : NULL;
}
EXPORT uint64_t RTLogBufferGetResourceSize(const struct rtbuffer *b, uint32_t id)
{
	assert(b);
	const struct resource *r = find(b, id);
	return r ? r->size : 0;
}
EXPORT void *RTLogBufferAllocateResource(struct rtbuffer *b, uint32_t id, uint64_t size)
{
	assert(b);
	uint64_t n = b->count, al = (size + 7) & ~7ull, off = sizeof *b;
	if (n) off = (b->res[n - 1].offset + b->res[n - 1].size + 7) & ~7ull;
	assert(off + al <= b->size);
	assert(n < 15);
	b->res[n] = (struct resource){ id, 0, off, al };
	b->count = n + 1; b->used += al;
	void *p = off <= b->size ? (uint8_t *)b + off : NULL;
	assert(((uintptr_t)p & 7) == 0);
	return p;
}
EXPORT void *RTLogBufferAddResource(struct rtbuffer *b, uint32_t id, const void *data, uint64_t size)
{
	void *p = RTLogBufferAllocateResource(b, id, size);
	if (p && data) memcpy(p, data, size);
	return p;
}
EXPORT uint64_t RTLogBufferRequiredStorageSize(const uint64_t *sizes, uint64_t n)
{
	if (n >= 15) return 0;
	uint64_t off = sizeof(struct rtbuffer);
	for (uint64_t i = 0; i < n; i++) off = (off + ((sizes[i] + 7) & ~7ull) + 7) & ~7ull;
	return n ? off : 0;
}
EXPORT void RTLogBufferIterate(const struct rtbuffer *b, void (*cb)(const struct resource *, void *), void *ctx)
{
	assert(b); assert(cb);
	if (RTLogBufferCheckStatus(b)) return;
	for (uint64_t i = 0; i < b->count; i++) cb(&b->res[i], ctx);
}
EXPORT int RTBinIndexForType(int type)
{
	switch (type) { case 0: return 3; case 1: return 2; case 2: return 1; case 0x10: case 0x11: return 4; }
	abort();
}

// ---- connection to logd's real time service: the buffer's memory entry is sent over XPC
extern xpc_object_t xpc_connection_create_mach_service(const char *, void *, uint64_t);
extern void xpc_connection_set_event_handler(xpc_object_t, void (^)(xpc_object_t)), xpc_connection_activate(xpc_object_t),
	xpc_connection_send_message(xpc_object_t, xpc_object_t), xpc_connection_cancel(xpc_object_t), xpc_dictionary_set_mach_send(xpc_object_t, const char *, mach_port_t);
static xpc_object_t connection;
static bool connected;
static os_unfair_lock connect_lock = OS_UNFAIR_LOCK_INIT;
static int config;
static mach_vm_address_t shmem;
static mach_vm_size_t shmem_size;
static struct ring bins[6];
static const struct { uint32_t count; uint32_t size; } bin_config[6] = { { 64, 0x40 }, { 256, 0x40 }, { 256, 0x40 }, { 2048, 0x40 }, { 16, 0x60 }, { 16, 0x50 } };

EXPORT int RTLogConnectMemoryConfigFromString(const char *s)
{
	if (!s || !strcasecmp(s, "default")) return 0;
	if (!strcasecmp(s, "small")) return 1;
	if (!strcasecmp(s, "medium")) return 2;
	return !strcasecmp(s, "large") ? 3 : 0;
}

static void connect_buffer(int cfg)
{
	int shift = cfg == 3 ? 2 : cfg == 2;
	uint64_t sizes[9];
	uint32_t count[6];
	for (int i = 0; i < 6; i++) {
		count[i] = bin_config[i].count << (i ? shift : 0);
		sizes[i] = (uint64_t)(bin_config[i].size + 4) * count[i] + 8;
	}
	sizes[6] = 0x60; sizes[7] = 0x50; sizes[8] = 0x800;
	mach_vm_size_t need = RTLogBufferRequiredStorageSize(sizes, 9);
	if (mach_vm_allocate(mach_task_self(), &shmem, need, VM_FLAGS_ANYWHERE)) return;
	memory_object_size_t n = need; mach_port_t entry = MACH_PORT_NULL;
	if (mach_make_memory_entry_64(mach_task_self(), &n, shmem, 3 /* read, write */, &entry, MACH_PORT_NULL)) return;
	shmem_size = n;
	struct rtbuffer *b = (void *)shmem;
	RTLogBufferInitialize(b, need);
	for (int i = 0; i < 6; i++) {
		void *p = RTLogBufferAllocateResource(b, (uint32_t)i, sizes[i]);
		RTLogRingBufferCreateManaged(&bins[i], p, count[i], bin_config[i].size);
	}
	for (int i = 6; i < 9; i++) RTLogBufferAllocateResource(b, (uint32_t)i, sizes[i]);
	connection = xpc_connection_create_mach_service("com.apple.logd.realtime", NULL, 0);
	xpc_connection_set_event_handler(connection, ^(xpc_object_t e) { (void)e; });
	xpc_connection_activate(connection);
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(m, "rt_message_type", 0);
	xpc_dictionary_set_uint64(m, "rt_shmem_size", shmem_size);
	xpc_dictionary_set_mach_send(m, "rt_shmem_descriptor", entry);
	xpc_connection_send_message(connection, m);
	xpc_release(m);
}
EXPORT bool RTLogConnect(void)
{
	if (connected) return true;
	int cfg = RTLogConnectMemoryConfigFromString(getenv("OSLogRTBufferConfig"));
	os_unfair_lock_lock(&connect_lock);
	bool was = connection != NULL;
	if (!was && logd_possible()) { config = cfg; connect_buffer(cfg); connected = connection != NULL; }
	os_unfair_lock_unlock(&connect_lock);
	return was;
}
EXPORT void RTLogDisconnect(void)
{
	if (!connected) return;
	if (connection) { xpc_connection_cancel(connection); xpc_release(connection); connection = NULL; }
	connected = false;
}
EXPORT void RTLogConnectRingBuffer(const int *cfg)
{
	assert(cfg);
	config = *cfg;
	connect_buffer(config);
}
