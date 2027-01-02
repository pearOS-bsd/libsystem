/* SPDX-License-Identifier: BSD-2-Clause */
/* how libsandbox builds TinyScheme: every file that includes scheme.h includes this one instead */
#ifndef PEAR_TINYSCHEME_CONFIG_H
#define PEAR_TINYSCHEME_CONFIG_H

#define	STANDALONE	0
#define	USE_INTERFACE	1
#define	USE_MATH	0
#define	USE_STRLWR	0
#define	STRBUFFSIZE	8192		/* the longest string or symbol */
#define	CELL_NSEGMENT	400		/* of 5000 cells: Apple's application profile needs some hundred thousand */

#include "scheme.h"

#endif
