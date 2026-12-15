/* SPDX-License-Identifier: BSD-2-Clause */
/* <libcharset.h>: the interface of /usr/lib/libcharset.1.dylib (API names are Apple's) */
#ifndef _LIBCHARSET_H
#define _LIBCHARSET_H
#ifdef __cplusplus
extern "C" {
#endif
const char *locale_charset(void);
void libcharset_set_relocation_prefix(const char *orig_prefix, const char *curr_prefix);
#ifdef __cplusplus
}
#endif
#endif
