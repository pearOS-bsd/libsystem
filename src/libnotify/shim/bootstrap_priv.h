/* pearOS shim (BSD-2-Clause) for <bootstrap_priv.h>: bootstrap_look_up2 and its flag.  BOOTSTRAP_PRIVILEGED_SERVER = 8
 * is the 5th argument (r8d = 8) of the call in the system libsystem_notify (dyld_info -disassemble, macOS 26.7.2 x86_64). */
#ifndef PEAR_BOOTSTRAP_PRIV_H
#define PEAR_BOOTSTRAP_PRIV_H
#include <mach/mach.h>
#include <servers/bootstrap.h>
#define BOOTSTRAP_PRIVILEGED_SERVER 8
extern kern_return_t bootstrap_look_up2(mach_port_t bp, const name_t service_name, mach_port_t *sp, pid_t target_pid, uint64_t flags);
#endif
