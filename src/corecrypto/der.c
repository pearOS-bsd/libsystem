/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * DER (X.690) as corecrypto's callers use it.  A tag is a word with the class and constructed bits of the first byte at the top and the number below.
 * Encoding runs backwards: each call writes before der_end and returns the new end.  Every call answers NULL (or false) on what does not fit, and passes NULL on.
 */
#include "pear_cc.h"

#define TOP(b) ((ccder_tag)(b) << 56)
#define NUMBER(t) ((t) & 0x1fffffffffffffffULL)
#define SEQUENCE (TOP(0x20) | 0x10)
enum { INTEGER = 2, BITSTRING = 3, OCTET_STRING = 4, OID = 6 };

size_t ccder_sizeof_tag(ccder_tag t)
{
	size_t n = 1;
	if (NUMBER(t) >= 31) for (uint64_t v = NUMBER(t); v; v >>= 7) n++;
	return n;
}
size_t ccder_sizeof_len(size_t len)
{
	size_t n = 1;
	if (len >= 128) for (size_t v = len; v; v >>= 8) n++;
	return n;
}
size_t ccder_sizeof(ccder_tag t, size_t len) { return ccder_sizeof_tag(t) + ccder_sizeof_len(len) + len; }
static size_t u64_size(uint64_t v) { return v ? (64 - __builtin_clzll(v)) / 8 + 1 : 1; }
size_t ccder_sizeof_implicit_uint64(ccder_tag t, uint64_t v) { return ccder_sizeof(t, u64_size(v)); }
size_t ccder_sizeof_uint64(uint64_t v) { return ccder_sizeof_implicit_uint64(INTEGER, v); }
size_t ccder_sizeof_implicit_integer(ccder_tag t, cc_size n, const cc_unit *s) { return ccder_sizeof(t, ccn_write_int_size(n, s)); }
size_t ccder_sizeof_integer(cc_size n, const cc_unit *s) { return ccder_sizeof_implicit_integer(INTEGER, n, s); }
size_t ccder_sizeof_implicit_octet_string(ccder_tag t, cc_size n, const cc_unit *s) { return ccder_sizeof(t, ccn_write_uint_size(n, s)); }
size_t ccder_sizeof_octet_string(cc_size n, const cc_unit *s) { return ccder_sizeof_implicit_octet_string(OCTET_STRING, n, s); }
size_t ccder_sizeof_implicit_raw_octet_string(ccder_tag t, size_t len) { return ccder_sizeof(t, len); }
size_t ccder_sizeof_raw_octet_string(size_t len) { return ccder_sizeof(OCTET_STRING, len); }
size_t ccder_sizeof_oid(const uint8_t *oid) { return 2 + (size_t)oid[1]; }

/* ---- encoding ---- */
#define ROOM(n) if (!end || (size_t)(end - der) < (n)) return NULL
uint8_t *ccder_encode_tag(ccder_tag t, const uint8_t *der, uint8_t *end)
{
	uint8_t first = t >> 56 & 0xe0;
	ROOM(ccder_sizeof_tag(t));
	if (NUMBER(t) < 31) { *--end = first | NUMBER(t); return end; }
	for (uint64_t v = NUMBER(t), more = 0; v; v >>= 7, more = 0x80) *--end = (v & 0x7f) | more;
	*--end = first | 0x1f;
	return end;
}
uint8_t *ccder_encode_len(size_t len, const uint8_t *der, uint8_t *end)
{
	ROOM(ccder_sizeof_len(len));
	if (len < 128) { *--end = len; return end; }
	int n = 0;
	for (size_t v = len; v; v >>= 8, n++) *--end = v;
	*--end = 0x80 | n;
	return end;
}
uint8_t *ccder_encode_tl(ccder_tag t, size_t len, const uint8_t *der, uint8_t *end) { return ccder_encode_tag(t, der, ccder_encode_len(len, der, end)); }
uint8_t *ccder_encode_constructed_tl(ccder_tag t, const uint8_t *body_end, const uint8_t *der, uint8_t *end)
{
	if (!end) return NULL;
	return ccder_encode_tl(t, body_end - end, der, end);
}
uint8_t *ccder_encode_body_nocopy(size_t len, const uint8_t *der, uint8_t *end) { ROOM(len); return end - len; }
uint8_t *ccder_encode_body(size_t len, const uint8_t *body, const uint8_t *der, uint8_t *end)
{
	ROOM(len);
	if (len) memmove(end - len, body, len);
	return end - len;
}
uint8_t *ccder_encode_implicit_raw_octet_string(ccder_tag t, size_t len, const uint8_t *s, const uint8_t *der, uint8_t *end)
{
	return ccder_encode_tl(t, len, der, ccder_encode_body(len, s, der, end));
}
uint8_t *ccder_encode_raw_octet_string(size_t len, const uint8_t *s, const uint8_t *der, uint8_t *end) { return ccder_encode_implicit_raw_octet_string(OCTET_STRING, len, s, der, end); }
uint8_t *ccder_encode_oid(const uint8_t *oid, const uint8_t *der, uint8_t *end) { return ccder_encode_body(ccder_sizeof_oid(oid), oid, der, end); }
uint8_t *ccder_encode_implicit_uint64(ccder_tag t, uint64_t v, const uint8_t *der, uint8_t *end)
{
	size_t n = u64_size(v);
	ROOM(n);
	for (size_t i = 0; i < n; i++, v >>= 8) *--end = v;
	return ccder_encode_tl(t, n, der, end);
}
uint8_t *ccder_encode_uint64(uint64_t v, const uint8_t *der, uint8_t *end) { return ccder_encode_implicit_uint64(INTEGER, v, der, end); }
static uint8_t *number(ccder_tag t, size_t len, cc_size n, const cc_unit *s, const uint8_t *der, uint8_t *end)
{
	ROOM(len);
	end -= len;
	ccn_write_uint_padded(n, s, len, end);
	return ccder_encode_tl(t, len, der, end);
}
uint8_t *ccder_encode_implicit_integer(ccder_tag t, cc_size n, const cc_unit *s, const uint8_t *der, uint8_t *end) { return number(t, ccn_write_int_size(n, s), n, s, der, end); }
uint8_t *ccder_encode_integer(cc_size n, const cc_unit *s, const uint8_t *der, uint8_t *end) { return ccder_encode_implicit_integer(INTEGER, n, s, der, end); }
uint8_t *ccder_encode_implicit_octet_string(ccder_tag t, cc_size n, const cc_unit *s, const uint8_t *der, uint8_t *end) { return number(t, ccn_write_uint_size(n, s), n, s, der, end); }
uint8_t *ccder_encode_octet_string(cc_size n, const cc_unit *s, const uint8_t *der, uint8_t *end) { return ccder_encode_implicit_octet_string(OCTET_STRING, n, s, der, end); }

/* ---- decoding ---- */
const uint8_t *ccder_decode_tag(ccder_tag *tag, const uint8_t *der, const uint8_t *end)
{
	if (!der || der >= end) return NULL;
	uint8_t first = *der++;
	uint64_t v = first & 0x1f;
	if (v == 31) {
		v = 0;
		if (der < end && *der == 0x80) return NULL;
		do {
			if (der >= end || v >> 54) return NULL;
			v = v << 7 | (*der & 0x7f);
		} while (*der++ & 0x80);
		if (v < 31) return NULL;
	}
	if (tag) *tag = TOP(first & 0xe0) | v;
	return der;
}
static const uint8_t *decode_len(size_t *len, const uint8_t *der, const uint8_t *end, int strict)
{
	if (len) *len = 0;
	if (!der || der >= end) return NULL;
	size_t v = *der++;
	if (v >= 128) {
		size_t n = v & 0x7f;
		if (!n || n > 4 || n > (size_t)(end - der)) return NULL;
		if (strict && !*der) return NULL;
		for (v = 0; n--;) v = v << 8 | *der++;
		if (strict && v < 128) return NULL;
	}
	if (v > (size_t)(end - der)) return NULL;
	if (len) *len = v;
	return der;
}
const uint8_t *ccder_decode_len(size_t *len, const uint8_t *der, const uint8_t *end) { return decode_len(len, der, end, 0); }
const uint8_t *ccder_decode_len_strict(size_t *len, const uint8_t *der, const uint8_t *end) { return decode_len(len, der, end, 1); }
static const uint8_t *decode_tl(ccder_tag expected, size_t *len, const uint8_t *der, const uint8_t *end, int strict)
{
	ccder_tag t;
	der = ccder_decode_tag(&t, der, end);
	return der && t == expected ? decode_len(len, der, end, strict) : NULL;
}
const uint8_t *ccder_decode_tl(ccder_tag t, size_t *len, const uint8_t *der, const uint8_t *end) { return decode_tl(t, len, der, end, 0); }
const uint8_t *ccder_decode_tl_strict(ccder_tag t, size_t *len, const uint8_t *der, const uint8_t *end) { return decode_tl(t, len, der, end, 1); }
static const uint8_t *constructed(ccder_tag t, const uint8_t **body_end, const uint8_t *der, const uint8_t *end, int strict)
{
	size_t len;
	der = decode_tl(t, &len, der, end, strict);
	if (der) *body_end = der + len;
	return der;
}
const uint8_t *ccder_decode_constructed_tl(ccder_tag t, const uint8_t **body_end, const uint8_t *der, const uint8_t *end) { return constructed(t, body_end, der, end, 0); }
const uint8_t *ccder_decode_constructed_tl_strict(ccder_tag t, const uint8_t **body_end, const uint8_t *der, const uint8_t *end) { return constructed(t, body_end, der, end, 1); }
const uint8_t *ccder_decode_sequence_tl(const uint8_t **body_end, const uint8_t *der, const uint8_t *end) { return constructed(SEQUENCE, body_end, der, end, 0); }
const uint8_t *ccder_decode_sequence_tl_strict(const uint8_t **body_end, const uint8_t *der, const uint8_t *end) { return constructed(SEQUENCE, body_end, der, end, 1); }

/* a non-negative INTEGER: its magnitude without the sign byte */
static const uint8_t *decode_mag(const uint8_t **mag, size_t *mlen, const uint8_t *der, const uint8_t *end, int strict)
{
	size_t len;
	der = decode_tl(INTEGER, &len, der, end, strict);
	if (!der || !len || (der[0] & 0x80)) return NULL;
	const uint8_t *next = der + len;
	if (len > 1 && !der[0] && !(der[1] & 0x80)) return NULL;
	while (len && !*der) der++, len--;
	*mag = der; *mlen = len;
	return next;
}
static const uint8_t *decode_uint(cc_size n, cc_unit *r, const uint8_t *der, const uint8_t *end, int strict)
{
	const uint8_t *m; size_t len;
	const uint8_t *next = decode_mag(&m, &len, der, end, strict);
	return next && !ccn_read_uint(n, r, len, m) ? next : NULL;
}
const uint8_t *ccder_decode_uint(cc_size n, cc_unit *r, const uint8_t *der, const uint8_t *end) { return decode_uint(n, r, der, end, 0); }
const uint8_t *ccder_decode_uint_strict(cc_size n, cc_unit *r, const uint8_t *der, const uint8_t *end) { return decode_uint(n, r, der, end, 1); }
const uint8_t *ccder_decode_uint_n(cc_size *n, const uint8_t *der, const uint8_t *end)
{
	const uint8_t *m; size_t len;
	const uint8_t *next = decode_mag(&m, &len, der, end, 0);
	if (next) *n = (len + 7) / 8;
	return next;
}
const uint8_t *ccder_decode_uint64(uint64_t *r, const uint8_t *der, const uint8_t *end)
{
	const uint8_t *m; size_t len;
	const uint8_t *next = decode_mag(&m, &len, der, end, 0);
	if (!next || len > 8) return NULL;
	uint64_t v = 0;
	while (len--) v = v << 8 | *m++;
	if (r) *r = v;
	return next;
}
static const uint8_t *seqii(cc_size n, cc_unit *r, cc_unit *s, const uint8_t *der, const uint8_t *end, int strict)
{
	const uint8_t *body_end = NULL;
	der = constructed(SEQUENCE, &body_end, der, end, strict);
	if (!der) return NULL;
	der = decode_uint(n, r, der, body_end, strict);
	der = decode_uint(n, s, der, body_end, strict);
	return der == body_end ? der : NULL;
}
const uint8_t *ccder_decode_seqii(cc_size n, cc_unit *r, cc_unit *s, const uint8_t *der, const uint8_t *end) { return seqii(n, r, s, der, end, 0); }
const uint8_t *ccder_decode_seqii_strict(cc_size n, cc_unit *r, cc_unit *s, const uint8_t *der, const uint8_t *end) { return seqii(n, r, s, der, end, 1); }
const uint8_t *ccder_decode_bitstring(const uint8_t **bits, size_t *bit_count, const uint8_t *der, const uint8_t *end)
{
	size_t len;
	der = decode_tl(BITSTRING, &len, der, end, 0);
	if (!der || !len || der[0] > 7) return NULL;
	*bits = der + 1;
	*bit_count = len > 1 ? (len - 1) * 8 - der[0] : 0;
	return der + len;
}
const uint8_t *ccder_decode_oid(const uint8_t **oid, const uint8_t *der, const uint8_t *end)
{
	size_t len;
	const uint8_t *body = decode_tl(OID, &len, der, end, 0);
	if (!body) return NULL;
	*oid = der;
	return body + len;
}
cc_size ccder_decode_rsa_pub_n(const uint8_t *der, const uint8_t *end)
{
	const uint8_t *body_end = NULL;
	cc_size n = 0;
	der = constructed(SEQUENCE, &body_end, der, end, 0);
	return der && ccder_decode_uint_n(&n, der, body_end) ? n : 0;
}

/* ---- the same over a blob: the read position (decoding) or the end (encoding) moves, and only on success ---- */
static bool moved(ccder_read_blob *b, const uint8_t *p) { if (p) b->der = p; return p != NULL; }
bool ccder_blob_decode_tag(ccder_read_blob *b, ccder_tag *tag) { return moved(b, ccder_decode_tag(tag, b->der, b->der_end)); }
bool ccder_blob_decode_len(ccder_read_blob *b, size_t *len) { return moved(b, decode_len(len, b->der, b->der_end, 0)); }
bool ccder_blob_decode_len_strict(ccder_read_blob *b, size_t *len) { return moved(b, decode_len(len, b->der, b->der_end, 1)); }
/* as Apple's: the tag is consumed even when what follows is refused */
static bool blob_tl(ccder_read_blob *b, ccder_tag expected, size_t *len, int strict)
{
	ccder_tag t;
	if (len) *len = 0;
	if (!ccder_blob_decode_tag(b, &t) || t != expected) return false;
	return moved(b, decode_len(len, b->der, b->der_end, strict));
}
bool ccder_blob_decode_tl(ccder_read_blob *b, ccder_tag t, size_t *len) { return blob_tl(b, t, len, 0); }
bool ccder_blob_decode_tl_strict(ccder_read_blob *b, ccder_tag t, size_t *len) { return blob_tl(b, t, len, 1); }
static bool range(ccder_read_blob *b, ccder_tag t, ccder_read_blob *r, int strict)
{
	size_t len;
	const uint8_t *p = decode_tl(t, &len, b->der, b->der_end, strict);
	if (!p) return false;
	r->der = p; r->der_end = p + len;
	b->der = p + len;
	return true;
}
bool ccder_blob_decode_range(ccder_read_blob *b, ccder_tag t, ccder_read_blob *r) { return range(b, t, r, 0); }
bool ccder_blob_decode_range_strict(ccder_read_blob *b, ccder_tag t, ccder_read_blob *r) { return range(b, t, r, 1); }
bool ccder_blob_decode_sequence_tl(ccder_read_blob *b, ccder_read_blob *r) { return range(b, SEQUENCE, r, 0); }
bool ccder_blob_decode_sequence_tl_strict(ccder_read_blob *b, ccder_read_blob *r) { return range(b, SEQUENCE, r, 1); }
bool ccder_blob_decode_uint(ccder_read_blob *b, cc_size n, cc_unit *r) { return moved(b, ccder_decode_uint(n, r, b->der, b->der_end)); }
bool ccder_blob_decode_uint_strict(ccder_read_blob *b, cc_size n, cc_unit *r) { return moved(b, ccder_decode_uint_strict(n, r, b->der, b->der_end)); }
bool ccder_blob_decode_uint_n(ccder_read_blob *b, cc_size *n) { return moved(b, ccder_decode_uint_n(n, b->der, b->der_end)); }
bool ccder_blob_decode_uint64(ccder_read_blob *b, uint64_t *r) { return moved(b, ccder_decode_uint64(r, b->der, b->der_end)); }
bool ccder_blob_decode_oid(ccder_read_blob *b, const uint8_t **oid) { return moved(b, ccder_decode_oid(oid, b->der, b->der_end)); }
bool ccder_blob_decode_seqii(ccder_read_blob *b, cc_size n, cc_unit *r, cc_unit *s) { return moved(b, ccder_decode_seqii(n, r, s, b->der, b->der_end)); }
bool ccder_blob_decode_bitstring(ccder_read_blob *b, ccder_read_blob *bits, size_t *bit_count)
{
	const uint8_t *start;
	const uint8_t *p = ccder_decode_bitstring(&start, bit_count, b->der, b->der_end);
	if (!p) return false;
	bits->der = start; bits->der_end = p;
	b->der = p;
	return true;
}
static bool back(ccder_blob *b, uint8_t *p) { if (p) b->der_end = p; return p != NULL; }
bool ccder_blob_reserve(ccder_blob *b, size_t len, ccder_blob *r)
{
	uint8_t *p = ccder_encode_body_nocopy(len, b->der, b->der_end);
	if (!p) return false;
	r->der = p; r->der_end = b->der_end;
	b->der_end = p;
	return true;
}
bool ccder_blob_reserve_tl(ccder_blob *b, ccder_tag t, size_t len, ccder_blob *r)
{
	ccder_blob c = *b, body;
	if (!ccder_blob_reserve(&c, len, &body) || !back(&c, ccder_encode_tl(t, len, c.der, c.der_end))) return false;
	*b = c; *r = body;
	return true;
}
bool ccder_blob_encode_tag(ccder_blob *b, ccder_tag t) { return back(b, ccder_encode_tag(t, b->der, b->der_end)); }
bool ccder_blob_encode_len(ccder_blob *b, size_t len) { return back(b, ccder_encode_len(len, b->der, b->der_end)); }
bool ccder_blob_encode_tl(ccder_blob *b, ccder_tag t, size_t len) { return back(b, ccder_encode_tl(t, len, b->der, b->der_end)); }
bool ccder_blob_encode_body(ccder_blob *b, size_t len, const uint8_t *s) { return back(b, ccder_encode_body(len, s, b->der, b->der_end)); }
bool ccder_blob_encode_body_tl(ccder_blob *b, ccder_tag t, size_t len, const uint8_t *s) { return back(b, ccder_encode_implicit_raw_octet_string(t, len, s, b->der, b->der_end)); }
bool ccder_blob_encode_implicit_raw_octet_string(ccder_blob *b, ccder_tag t, size_t len, const uint8_t *s) { return ccder_blob_encode_body_tl(b, t, len, s); }
bool ccder_blob_encode_raw_octet_string(ccder_blob *b, size_t len, const uint8_t *s) { return ccder_blob_encode_body_tl(b, OCTET_STRING, len, s); }
bool ccder_blob_encode_implicit_uint64(ccder_blob *b, ccder_tag t, uint64_t v) { return back(b, ccder_encode_implicit_uint64(t, v, b->der, b->der_end)); }
bool ccder_blob_encode_uint64(ccder_blob *b, uint64_t v) { return back(b, ccder_encode_uint64(v, b->der, b->der_end)); }
bool ccder_blob_encode_implicit_integer(ccder_blob *b, ccder_tag t, cc_size n, const cc_unit *s) { return back(b, ccder_encode_implicit_integer(t, n, s, b->der, b->der_end)); }
bool ccder_blob_encode_integer(ccder_blob *b, cc_size n, const cc_unit *s) { return back(b, ccder_encode_integer(n, s, b->der, b->der_end)); }
bool ccder_blob_encode_implicit_octet_string(ccder_blob *b, ccder_tag t, cc_size n, const cc_unit *s) { return back(b, ccder_encode_implicit_octet_string(t, n, s, b->der, b->der_end)); }
bool ccder_blob_encode_octet_string(ccder_blob *b, cc_size n, const cc_unit *s) { return back(b, ccder_encode_octet_string(n, s, b->der, b->der_end)); }
bool ccder_blob_encode_oid(ccder_blob *b, const uint8_t *oid) { return back(b, ccder_encode_oid(oid, b->der, b->der_end)); }
