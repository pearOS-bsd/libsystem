/* SPDX-License-Identifier: BSD-2-Clause */
/* what FreeBSD's sha1.c, sha256c.c and sha512c.c expect and macOS's headers do not give (mac.sh only) */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/types.h>
#define explicit_bzero(p, n) memset_s((p), (n), 0, (n))
#ifndef __min_size
#define __min_size(x) static (x)
#endif
