/* SPDX-License-Identifier: BSD-2-Clause
 * pearOS: stand-in for a header libsystem_configuration's sources include (configd). */
/* the framework's logging (SC_log) is not available under libSystem: no messages */
#define SC_log(level, ...) ((void)0)
