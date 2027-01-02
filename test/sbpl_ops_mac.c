/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * macOS only: a rule for one operation covers others too ("network-inbound" covers "network-bind", a group covers its operations).
 * For every operation name, "(deny NAME)" in an allowing profile and "(allow NAME)" in a denying one are compiled by Apple's libsandbox
 * and by ours, and what each of the 200 operations decides is compared.  Where one of the two starts with a filter it is only counted.
 *   cc -I. -o sbpl_ops_mac test/sbpl_ops_mac.c ts.o -lsandbox && ./sbpl_ops_mac
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* the names of the operations: the table of the compiler itself */
#include "../src/closed/libsandbox/sbpl.c"

struct prof { char *name; unsigned char *data; size_t len; };
extern struct prof *sandbox_compile_string(const char *, void *, char **);

static unsigned word(const unsigned char *p) { return p[0] | p[1] << 8; }

/* 0 allow, 1 deny, -1 a filter decides */
static void
decisions(const unsigned char *c, int *out)
{
	const unsigned char *ops = c + 16 + 2 * word(c + 12) + 2 * c[5];
	const unsigned char *nodes = c + ((16 + 2 * word(c + 12) + 2 * c[5] + 2 * c[4] + 7) & ~7u);
	int i;

	for (i = 0; i < c[4]; i++) {
		const unsigned char *n = nodes + 8 * word(ops + 2 * i);

		out[i] = n[0] == 1 ? n[1] & 1 : -1;
	}
}

int
main(void)
{
	static const char *const forms[] = { "(version 3)(allow default)(deny %s)", "(version 3)(deny default)(allow %s)",
	    "(version 1)(allow default)(deny %s)", "(version 1)(deny default)(allow %s)" };
	long compared = 0, differ = 0, skipped = 0, filtered = 0;
	int op, f, i;

	for (op = 1; op < 200; op++)
		for (f = 0; f < 4; f++) {
			char text[256], *error = NULL;
			int a[256] = { 0 }, b[256] = { 0 };
			struct prof *p;
			void *code = NULL;
			size_t len = 0;

			snprintf(text, sizeof(text), forms[f], ops[op]);
			if ((p = sandbox_compile_string(text, NULL, &error)) == NULL) {
				skipped++;
				continue;
			}
			if (sbpl_compile(text, NULL, 0, &code, &len, &error) != 0) {
				printf("%s: ours: %s\n", text, error);
				differ++;
				continue;
			}
			decisions(p->data, a);
			decisions(code, b);
			for (i = 0; i < 200; i++) {
				compared++;
				if (a[i] != b[i] && (a[i] < 0 || b[i] < 0)) {
					filtered++;	/* one asks a filter (the caller's own process, mostly) */
				} else if (a[i] != b[i]) {
					differ++;
					printf("%s: %s: Apple %d, ours %d\n", text, ops[i], a[i], b[i]);
				}
			}
			free(code);
		}
	printf("sbpl_ops_mac: %ld decisions compared, %ld differ, %ld where one asks a filter, %ld profiles Apple refuses\n", compared, differ, filtered, skipped);
	return differ != 0;
}
