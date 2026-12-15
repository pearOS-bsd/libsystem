/* SPDX-License-Identifier: BSD-2-Clause: the part of launchd's <servers/bootstrap.h> that Libc's daemon.c uses */
#ifndef PEAR_SERVERS_BOOTSTRAP_H
#define PEAR_SERVERS_BOOTSTRAP_H
#include <mach/mach.h>
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_parent(mach_port_t bp, mach_port_t *parent_port);
#endif
