/* SPDX-License-Identifier: BSD-2-Clause: the part of launchd's <servers/bootstrap.h> that Libc's daemon.c uses */
#ifndef PEAR_SERVERS_BOOTSTRAP_H
#define PEAR_SERVERS_BOOTSTRAP_H
#include <mach/mach.h>
typedef char name_t[128];
typedef name_t *name_array_t;
typedef unsigned int bootstrap_property_t;
typedef bootstrap_property_t *bootstrap_property_array_t;
extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_parent(mach_port_t bp, mach_port_t *parent_port);
#endif
