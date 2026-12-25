/* SPDX-License-Identifier: BSD-2-Clause */
/* Conversions between big-endian byte strings and numbers of 64-bit words, least significant first. */
#include "pear_cc.h"

size_t ccn_bitlen(cc_size n, const cc_unit *s)
{
	while (n && !s[n - 1]) n--;
	return n ? 64 * n - __builtin_clzll(s[n - 1]) : 0;
}

int ccn_cmpn(cc_size ns, const cc_unit *s, cc_size nt, const cc_unit *t)
{
	for (cc_size i = ns > nt ? ns : nt; i--;) {
		cc_unit a = i < ns ? s[i] : 0, b = i < nt ? t[i] : 0;
		if (a != b) return a > b ? 1 : -1;
	}
	return 0;
}

int ccn_read_uint(cc_size n, cc_unit *r, size_t len, const uint8_t *data)
{
	while (len && !*data) data++, len--;
	if (len > n * 8) return CCERR_PARAMETER;
	memset(r, 0, n * 8);
	for (size_t i = 0; i < len; i++) r[i / 8] |= (cc_unit)data[len - 1 - i] << (8 * (i % 8));
	return 0;
}

size_t ccn_write_uint_size(cc_size n, const cc_unit *s) { return (ccn_bitlen(n, s) + 7) / 8; }

/* right-aligned in out, zeros before; a number too large for out loses its least significant bytes.  Returns the offset of the number. */
size_t ccn_write_uint_padded(cc_size n, const cc_unit *s, size_t out_size, uint8_t *out)
{
	size_t len = ccn_write_uint_size(n, s), skip = len > out_size ? len - out_size : 0, pad = len < out_size ? out_size - len : 0;

	memset(out, 0, pad);
	for (size_t i = 0; i < len - skip; i++) {
		size_t k = len - 1 - i;	/* byte k from the least significant end */
		out[pad + i] = s[k / 8] >> (8 * (k % 8));
	}
	return pad;
}

/* left-aligned: the number's own bytes (at most out_size of them), nothing else written */
void ccn_write_uint(cc_size n, const cc_unit *s, size_t out_size, void *out)
{
	size_t len = ccn_write_uint_size(n, s), count = len < out_size ? len : out_size;

	for (size_t i = 0; i < count; i++) {
		size_t k = len - 1 - i;
		((uint8_t *)out)[i] = s[k / 8] >> (8 * (k % 8));
	}
}

/* the two's complement form of a non-negative number: a zero byte first when the top bit is set, and for zero */
size_t ccn_write_int_size(cc_size n, const cc_unit *s) { return ccn_bitlen(n, s) / 8 + 1; }
void ccn_write_int(cc_size n, const cc_unit *s, size_t out_size, void *out) { ccn_write_uint_padded(n, s, out_size, out); }
