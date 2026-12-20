/* SPDX-License-Identifier: BSD-2-Clause
 * register_uexc_handler: system call 519 in macOS 26.7.2 (a plain stub of libsyscall: the arguments are passed as they are, the result and errno
 * as for every stub).  Apple's open source syscalls.master still lists 519 as enosys; darwinator answers what it answers for 519. */
#include "SYS.h"
#define SYS_register_uexc_handler 519
#if defined(__x86_64__)
__SYSCALL2(_register_uexc_handler, register_uexc_handler, 4, cerror_nocancel)
#endif
