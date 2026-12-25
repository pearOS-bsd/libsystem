/* SPDX-License-Identifier: BSD-2-Clause */
/* The big number calls that do arithmetic. */
#include "pear_cc_pk.h"

cc_unit ccn_add(cc_size n, cc_unit *r, const cc_unit *s, const cc_unit *t)
{
	cc_unit c = 0;
	for (cc_size i = 0; i < n; i++) {
		unsigned __int128 v = (unsigned __int128)s[i] + t[i] + c;
		r[i] = (cc_unit)v;
		c = (cc_unit)(v >> 64);
	}
	return c;
}

cc_unit ccn_add1(cc_size n, cc_unit *r, const cc_unit *s, cc_unit v)
{
	for (cc_size i = 0; i < n; i++) {
		r[i] = s[i] + v;
		v = r[i] < v;
	}
	return v;
}

void ccn_set_bit(cc_unit *x, size_t k, unsigned value)
{
	if (value) x[k / 64] |= (cc_unit)1 << (k % 64);
	else x[k / 64] &= ~((cc_unit)1 << (k % 64));
}

/* reverses the bytes of the whole number */
void ccn_swap(cc_size n, cc_unit *s)
{
	for (cc_size i = 0; i < (n + 1) / 2; i++) {
		cc_unit a = __builtin_bswap64(s[i]), b = __builtin_bswap64(s[n - 1 - i]);
		s[i] = b;
		s[n - 1 - i] = a;
	}
}

void ccn_zero(cc_size n, cc_unit *r) { cc_clear(n * sizeof *r, r); }
