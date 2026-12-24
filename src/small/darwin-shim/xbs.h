/* SPDX-License-Identifier: BSD-2-Clause: forced into the libdarwin build: the system headers (angle brackets, so libdarwin/h is not taken for them), a libsyscall variable and two values of <servers/bootstrap.h>. */
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
extern bool _os_xbs_chrooted;
#ifndef BOOTSTRAP_NOT_PRIVILEGED
#define BOOTSTRAP_NOT_PRIVILEGED 1100
#define BOOTSTRAP_NO_CHILDREN 1106
#endif
/* os_crash() with arguments composes its message with libtrace's os_log_send_and_compose, which this log_private.h does not have: the crash message is the
 * format string (the arguments are lost; Apple's library fills them in).  Only the text of a fatal error differs. */
#define os_log_send_and_compose(flags, pfmt, buf, size, log, type, fmt, ...) ({ *(pfmt) = (fmt); strlcpy((buf), (fmt), (size)); (buf); })
