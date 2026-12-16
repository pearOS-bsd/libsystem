/* SPDX-License-Identifier: BSD-2-Clause: the private bootstrap call Libinfo makes (ds_module.c); libxpc / launchd answer it, the symbol binds at run time */
#pragma once
#include <mach/mach.h>
#include <servers/bootstrap.h>
#define BOOTSTRAP_PRIVILEGED_SERVER 0x1
#ifndef BOOTSTRAP_SUCCESS
#define BOOTSTRAP_SUCCESS 0
#define BOOTSTRAP_UNKNOWN_SERVICE 1102
#endif
#ifndef PEAR_BOOTSTRAP_LOOK_UP
#define PEAR_BOOTSTRAP_LOOK_UP
kern_return_t bootstrap_look_up(mach_port_t bp, const name_t service_name, mach_port_t *sp);
#endif
kern_return_t bootstrap_look_up2(mach_port_t bp, const char *service_name, mach_port_t *sp, pid_t target_pid, uint64_t flags);
