/* SPDX-License-Identifier: BSD-2-Clause */
/* what libcn takes from corecrypto's cc.h; macOS's SDK has no corecrypto headers (mac.sh only, the FreeBSD build has xnu's) */
#include <string.h>
#define cc_clear(n, p) memset_s((p), (n), 0, (n))
#ifndef CC_MIN
#define CC_MIN(a, b) ((a) < (b) ? (a) : (b))
#define CC_MAX(a, b) ((a) > (b) ? (a) : (b))
#endif
