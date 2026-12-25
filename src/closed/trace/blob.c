// SPDX-License-Identifier: BSD-2-Clause
#include <time.h>
#include <ctype.h>
#include "trace.h"

static bool grow(blob_t *b, uint32_t need)
{
	uint64_t want = b->cap ? b->cap : 64;
	while (want < need) want *= 2;
	if (b->max && want > b->max) want = b->max;
	if (want <= b->cap) return false;
	char *p = b->heap ? realloc(b->p, want) : malloc(want);
	if (!p) return false;
	if (!b->heap && b->len) memcpy(p, b->p, b->len);
	b->p = p; b->cap = (uint32_t)want; b->heap = true;
	return true;
}

// A text blob keeps a NUL after its contents (one byte of cap is reserved for it); binary blobs do not.
uint32_t blob_add(blob_t *b, const void *d, size_t n)
{
	uint32_t res = b->binary ? 0 : 1;
	if (b->truncated) return 0;
	if (n > 0x7ffffff0) n = 0x7ffffff0;
	if (b->len + n + res > b->cap) grow(b, b->len + (uint32_t)n + res);
	if (b->len + n + res > b->cap) { n = b->cap > b->len + res ? b->cap - b->len - res : 0; b->truncated = true; }
	if (n) memcpy(b->p + b->len, d, n);
	b->len += (uint32_t)n;
	if (!b->binary && b->cap) b->p[b->len] = 0;
	return (uint32_t)n;
}
void blob_adds(blob_t *b, const char *s) { blob_add(b, s, strlen(s)); }
void blob_vaddf(blob_t *b, const char *f, va_list ap)
{
	char tmp[256], *p = tmp;
	va_list c; va_copy(c, ap);
	int n = vsnprintf(tmp, sizeof tmp, f, c);
	va_end(c);
	if (n < 0) return;
	if (n >= (int)sizeof tmp) { if (!(p = malloc((size_t)n + 1))) return; vsnprintf(p, (size_t)n + 1, f, ap); }
	blob_add(b, p, (size_t)n);
	if (p != tmp) free(p);
}
void blob_addf(blob_t *b, const char *f, ...) { va_list ap; va_start(ap, f); blob_vaddf(b, f, ap); va_end(ap); }

void blob_hexdump(blob_t *b, const void *d, size_t n)
{
	const uint8_t *p = d;
	blob_adds(b, "'");
	for (size_t i = 0; i < n; i++) blob_addf(b, i ? " %02X" : "%02X", p[i]);
	blob_adds(b, "'");
}

// style 0: date and time with nanoseconds, 1: with microseconds, 3: seconds; all with the zone offset (styles of %{time_t}d, %{timeval}P, %{timespec}P)
void blob_localtime(blob_t *b, long sec, long sub, int style)
{
	time_t t = sec; struct tm tm; char d[32], z[8];
	if (!localtime_r(&t, &tm)) { blob_addf(b, "%ld", sec); return; }
	strftime(d, sizeof d, "%Y-%m-%d %H:%M:%S", &tm);
	strftime(z, sizeof z, "%z", &tm);
	blob_adds(b, d);
	if (style == 1) blob_addf(b, ".%06ld", sub);
	if (style == 0) blob_addf(b, ".%09ld", sub);
	blob_adds(b, z);
}

char *blob_detach(blob_t *b, size_t *len)
{
	char *p = b->p;
	if (!b->heap) {
		while (!(p = malloc((size_t)b->len + 1))) ;
		if (b->len) memcpy(p, b->p, b->len);
		p[b->len] = 0;
	}
	if (len) *len = b->len;
	b->p = NULL; b->len = b->cap = 0; b->heap = false;
	return p;
}
