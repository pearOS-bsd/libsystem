/*
 * SPDX-License-Identifier: BSD-2-Clause
 * libcharset.1.dylib: locale_charset() as Apple's (libiconv-115, macOS 26.7.2) behaves.  Written from the disassembly of the
 * binary; Apple's libcharset.c is not used (its header is APSL 1.0).
 *
 * Apple's: the codeset of nl_langinfo(CODESET), mapped through an alias table that is built once.  Without CHARSETALIASDIR in the
 * environment the table is the single entry "*" -> "UTF-8", so the answer is always "UTF-8".  With CHARSETALIASDIR the table is
 * read from $CHARSETALIASDIR/charset.alias ("%64s %64s" per line, '#' comments, reading stops after a "*" entry, an empty value
 * means "ASCII"); an empty variable or an unreadable file gives an empty table, so the codeset is returned as it is.
 * (LIBCHARSET_CODESET exists only on Apple-internal systems and is not implemented.)
 */
#include <ctype.h>
#include <fcntl.h>
#include <langinfo.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libcharset.h>

struct alias { const char *from, *to; };

static const struct alias builtin[] = { { "*", "UTF-8" } };
static const struct alias *map;
static size_t nelem;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void
build_map(void)
{
	const char *dir = getenv("CHARSETALIASDIR");
	struct alias *a = NULL;
	size_t n = 0, cap = 0;
	int dfd = -1, fd = -1, c;
	FILE *fp = NULL;

	if (dir == NULL) {
		map = builtin;
		nelem = 1;
		return;
	}
	if (*dir != '\0')
		dfd = open(dir, O_DIRECTORY);
	if (dfd != -1)
		fd = openat(dfd, "charset.alias", O_RDONLY);
	if (fd != -1)
		fp = fdopen(fd, "r");
	while (fp != NULL && !feof(fp) && !ferror(fp)) {
		char from[65], to[65];

		c = getc(fp);
		if (c != EOF && isspace(c))
			continue;
		if (c == '#') {
			while ((c = getc(fp)) != EOF && c != '\n')
				;
			continue;
		}
		if (c == EOF)
			break;
		ungetc(c, fp);
		to[0] = '\0';
		if (fscanf(fp, "%64s %64s", from, to) != 2 || from[0] == '\0')
			break;
		if (n == cap) {
			size_t want = cap + (cap == 0 ? 8 : cap < 64 ? cap : 64);
			struct alias *g = realloc(a, want * sizeof(*a));
			if (g == NULL)
				break;
			a = g;
			cap = want;
		}
		a[n].from = strdup(from);
		a[n].to = strdup(to[0] != '\0' ? to : "ASCII");
		if (a[n].from == NULL || a[n].to == NULL) {
			free((void *)a[n].from);
			free((void *)a[n].to);
			break;
		}
		n++;
		if (strcmp(from, "*") == 0)
			break;
	}
	if (fp != NULL)
		fclose(fp);
	else if (fd != -1)
		close(fd);
	if (dfd != -1)
		close(dfd);
	map = a;
	nelem = n;
}

const char *
locale_charset(void)
{
	const char *codeset = nl_langinfo(CODESET);

	pthread_once(&once, build_map);
	for (size_t i = 0; i < nelem; i++) {
		if (strcmp(map[i].from, "*") == 0 || strcmp(map[i].from, codeset) == 0)
			return map[i].to;
	}
	return codeset;
}

/* Apple's does nothing */
void
libcharset_set_relocation_prefix(const char *orig_prefix, const char *curr_prefix)
{
	(void)orig_prefix;
	(void)curr_prefix;
}
