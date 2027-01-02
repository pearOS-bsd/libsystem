/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PEAR_SBPL_H
#define PEAR_SBPL_H
#include <stddef.h>

/*
 * A profile in the sandbox profile language to the byte code of macOS 26.7.2.  params: key, value, key, value ...  0: *code
 * (malloc) is *length bytes.  -1: *error (malloc) says why.  A subset of the language: no Scheme procedures (see sbpl.c).
 */
int	sbpl_compile(const char *text, const char *const *params, size_t count, void **code, size_t *length, char **error);

#endif
