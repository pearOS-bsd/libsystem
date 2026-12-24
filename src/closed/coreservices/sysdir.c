/*
 * SPDX-License-Identifier: BSD-2-Clause
 * sysdir(3) and NSSearchPath of libsystem_coreservices, written from the behaviour and the disassembly of macOS 26.7.2 (test/sysdir_test.c compares every
 * directory and domain mask).  The state is dir << 24 | index of the next path of the domain << 16 | domain bits left.
 */
#include <limits.h>
#include <pwd.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sysdir_table.h"

/* bits 0..3 are the public domains (user, local, network, system); 4..12 are Apple's private ones; 14 is "the application cryptex, after everything else" */
#define SYSTEM_BIT	3
#define CRYPTEX_APP	10
#define CRYPTEX_OS	11
#define CRYPTEX_LAST	14
#define PRIVATE_BITS	0x1ff0

static const struct sysdir_row *row(unsigned int dir, int bit)
{
	for (size_t i = 0; i < sizeof sysdir_rows / sizeof sysdir_rows[0]; i++)
		if (sysdir_rows[i].dir == dir && sysdir_rows[i].bit == bit) return &sysdir_rows[i];
	return NULL;
}

static bool valid(unsigned int dir) { return (dir >= 1 && dir <= 22) || dir == 100 || dir == 101; }

static unsigned int start(unsigned int dir, unsigned int mask, unsigned int strip)
{
	if (!valid(dir)) return 0;
	mask &= ~strip & 0x1fff;
	if ((mask & 0x408) == 0x8) mask |= 1u << CRYPTEX_LAST;
	if ((mask & 0xa) == 0xa) {	/* one directory for the local and the system domain is answered once */
		const struct sysdir_row *l = row(dir, 1), *s = row(dir, SYSTEM_BIT);
		if (l && s && !strcmp(l->path[0], s->path[0])) mask &= ~(1u << SYSTEM_BIT);
	}
	return dir << 24 | mask;
}

/* the domain to answer next; the cryptexes asked for by their own bits come before the system domain */
static int next_domain(unsigned int *mask)
{
	if (!(*mask & 0xffff)) return -1;
	int b = __builtin_ctz(*mask);
	if (b == SYSTEM_BIT && *mask & 1u << CRYPTEX_APP) return CRYPTEX_APP;
	if (b == SYSTEM_BIT && *mask & 1u << CRYPTEX_OS) return CRYPTEX_OS;
	if (b == CRYPTEX_LAST) { *mask = (*mask & ~(1u << CRYPTEX_LAST)) | 1u << CRYPTEX_APP; return CRYPTEX_APP; }
	return b;
}

static const char *next_root = "";
static void next_root_init(void)
{
	const char *e;
	if (!issetugid() && (e = getenv("NEXT_ROOT")) != NULL && (e = strdup(e)) != NULL) next_root = e;
}

static unsigned int next(unsigned int state, char *path)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	unsigned int dir = state >> 24, index = (state >> 16) & 0xff, mask = state & 0xffff;
	const struct sysdir_row *r;
	int bit;

	if (!valid(dir)) return 0;
	for (;;) {
		if ((bit = next_domain(&mask)) < 0) return 0;
		r = row(dir, bit);
		if (r && index < 4 && r->path[index]) break;
		mask &= ~(1u << bit);
		index = 0;
	}
	const char *p = r->path[index];
	if (dir == 100 || dir == 101) index++;		/* several directories in each domain */
	else mask &= ~(1u << bit);

	if (bit == 4) {		/* the home directory of the passwd entry, not $HOME */
		struct passwd pw, *found = NULL;
		long n = sysconf(_SC_GETPW_R_SIZE_MAX);
		char buf[n > 0 ? n : 4096];
		if (getpwuid_r(getuid(), &pw, buf, sizeof buf, &found) != 0 || !found) return next(dir << 24 | index << 16 | mask, path);
		strlcpy(path, found->pw_dir, PATH_MAX);
		p++;		/* the "~" */
	} else if (*p == '/') {
		pthread_once(&once, next_root_init);
		strlcpy(path, next_root, PATH_MAX);
	} else
		*path = 0;
	strlcat(path, p, PATH_MAX);
	return dir << 24 | index << 16 | mask;
}

unsigned int sysdir_start_search_path_enumeration(unsigned int dir, unsigned int mask) { return start(dir, mask, PRIVATE_BITS); }
unsigned int sysdir_start_search_path_enumeration_private(unsigned int dir, unsigned int mask) { return start(dir, mask, 0); }
unsigned int sysdir_get_next_search_path_enumeration(unsigned int state, char *path) { return next(state, path); }
unsigned int NSStartSearchPathEnumeration(unsigned int dir, unsigned int mask) { return start(dir, mask, PRIVATE_BITS); }
unsigned int NSStartSearchPathEnumerationPrivate(unsigned int dir, unsigned int mask) { return start(dir, mask, 0); }
unsigned int NSGetNextSearchPathEnumeration(unsigned int state, char *path) { return next(state, path); }
