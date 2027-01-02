/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PEAR_SBPL_H
#define PEAR_SBPL_H
#include <stddef.h>

/* what one compilation runs: the profiles of files (paths, ended by NULL), then text; either may be NULL */
struct sbpl_input {
	const char		*text;
	const char *const	*files;
	const char		*dir;		/* the folder that import looks in first */
	const char *const	*params;	/* key, value, key, value ... */
	size_t			count;		/* of the strings in params */
	const char		*entitlements;	/* *entitlements*: a Scheme list of (key . value) */
};

/*
 * A profile in the sandbox profile language to the byte code of macOS 26.7.2.  0: *code (malloc) is *length bytes.  -1: *error
 * (malloc) says why.
 */
int	sbpl_compile(const char *text, const char *const *params, size_t count, void **code, size_t *length, char **error);
int	sbpl_compile_input(const struct sbpl_input *input, void **code, size_t *length, char **error);

#endif
