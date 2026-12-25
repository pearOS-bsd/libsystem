/* SPDX-License-Identifier: BSD-2-Clause */
/* CommonRandomSPI.h includes this; macOS's SDK has no corecrypto headers (mac.sh only, the FreeBSD build has xnu's) */
#include <stddef.h>
#ifndef PEAR_CCRNG_H
#define PEAR_CCRNG_H
struct ccrng_state { int (*generate)(struct ccrng_state *, size_t, void *); };
#endif
