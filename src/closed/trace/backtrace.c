// SPDX-License-Identifier: BSD-2-Clause
// os_log_backtrace: a call stack as {image uuid, offset} pairs, and its serialized form: a u32 {0x12, uuid count, u16 frame count},
// the distinct uuids, the offsets, one uuid index per frame (0xff: none).
#include <execinfo.h>
#include <stdlib.h>
#include <uuid/uuid.h>
#include "trace.h"

struct frame { uuid_t uuid; uint32_t off; };		// image_offset of <execinfo.h>
struct os_log_backtrace { struct frame *f; uint32_t n; };
// by its symbol: newer macOS SDKs declare it with their own struct image_offset
extern void image_offsets(void *const *, struct frame *, int) __asm__("_backtrace_image_offsets");

EXPORT struct os_log_backtrace *os_log_backtrace_create_from_pcs(void *const *pcs, int n)
{
	struct os_log_backtrace *b = calloc(1, sizeof *b);
	if (!b) return NULL;
	b->n = n > 0 ? (uint32_t)n : 0;
	b->f = calloc(b->n ? b->n : 1, sizeof *b->f);
	if (b->n) image_offsets(pcs, b->f, n);
	return b;
}
EXPORT struct os_log_backtrace *os_log_backtrace_create_from_current(void)
{
	void *pcs[64];
	int n = backtrace(pcs, 64);
	return n > 1 ? os_log_backtrace_create_from_pcs(pcs + 1, n - 1) : os_log_backtrace_create_from_pcs(pcs, 0);
}
EXPORT struct os_log_backtrace *os_log_backtrace_create_from_return_address(const void *ra)
{
	void *pcs[64];
	int n = backtrace(pcs, 64), i = 0;
	while (i < n && pcs[i] != ra) i++;
	if (i == n) { pcs[0] = (void *)ra; return os_log_backtrace_create_from_pcs(pcs, 1); }
	return os_log_backtrace_create_from_pcs(pcs + i, n - i);
}
EXPORT void os_log_backtrace_destroy(struct os_log_backtrace *b) { if (b) { free(b->f); free(b); } }
EXPORT struct frame *os_log_backtrace_get_frames(struct os_log_backtrace *b) { return b->f; }
EXPORT uint32_t os_log_backtrace_get_length(struct os_log_backtrace *b) { return b->n; }

void os_log_backtrace_serialize_to_blob_(struct os_log_backtrace *b, blob_t *out)
{
	uuid_t uu[255]; uint8_t idx[256]; unsigned nu = 0, n = b->n > 256 ? 256 : b->n;
	for (unsigned i = 0; i < n; i++) {
		idx[i] = 0xff;
		if (uuid_is_null(b->f[i].uuid)) continue;
		unsigned j = 0;
		while (j < nu && uuid_compare(uu[j], b->f[i].uuid)) j++;
		if (j == nu) { if (nu == 255) continue; uuid_copy(uu[nu++], b->f[i].uuid); }
		idx[i] = (uint8_t)j;
	}
	uint32_t h = 0x12 | nu << 8 | n << 16, start = out->len;
	blob_add(out, &h, 4);
	// the uuids are stored from the one met last: the first frame's image has the highest index
	for (unsigned j = nu; j-- > 0; ) blob_add(out, uu[j], sizeof(uuid_t));
	for (unsigned i = 0; i < n; i++) { if (idx[i] != 0xff) idx[i] = (uint8_t)(nu - 1 - idx[i]); blob_add(out, &b->f[i].off, 4); }
	blob_add(out, idx, n);
	uint32_t zero = 0;
	blob_add(out, &zero, -(out->len - start) & 3);
}
EXPORT void os_log_backtrace_serialize_to_blob(struct os_log_backtrace *b, blob_t *out) { os_log_backtrace_serialize_to_blob_(b, out); }

EXPORT void *os_log_backtrace_copy_serialized_buffer(struct os_log_backtrace *b, size_t *len)
{
	char stack[512];
	blob_t o = { stack, 0, sizeof stack, 0x10000, false, false, true };
	os_log_backtrace_serialize_to_blob_(b, &o);
	return blob_detach(&o, len);
}
// reads one serialized backtrace from *buf and moves *buf and *len past it
EXPORT struct os_log_backtrace *os_log_backtrace_create_from_buffer(const void **buf, size_t *len)
{
	const uint8_t *p = *buf;
	if (*len < 4 || p[0] != 0x12) return NULL;
	unsigned nu = p[1]; uint16_t n; memcpy(&n, p + 2, 2);
	size_t total = (4 + nu * 16u + n * 5u + 3) & ~(size_t)3;
	if (total > *len) return NULL;
	const uint8_t *uu = p + 4, *off = uu + nu * 16, *idx = off + n * 4;
	struct os_log_backtrace *b = calloc(1, sizeof *b);
	if (!b || !(b->f = calloc(n ? n : 1, sizeof *b->f))) { free(b); return NULL; }
	b->n = n;
	for (unsigned i = 0; i < n; i++) {
		if (idx[i] != 0xff) { if (idx[i] >= nu) { os_log_backtrace_destroy(b); return NULL; } memcpy(b->f[i].uuid, uu + idx[i] * 16, 16); }
		memcpy(&b->f[i].off, off + i * 4, 4);
	}
	*buf = p + total; *len -= total;
	return b;
}
static void describe(struct os_log_backtrace *b, blob_t *out)
{
	for (uint32_t i = 0; i < b->n; i++) {
		char u[37]; uuid_unparse_upper(b->f[i].uuid, u);
		blob_addf(out, "%s +0x%x\n", u, b->f[i].off);
	}
}
EXPORT void os_log_backtrace_print_to_blob(struct os_log_backtrace *b, blob_t *out) { describe(b, out); }
EXPORT char *os_log_backtrace_copy_description(struct os_log_backtrace *b)
{
	char stack[512]; BLOB_ON(o, stack);
	describe(b, &o);
	return blob_detach(&o, NULL);
}
