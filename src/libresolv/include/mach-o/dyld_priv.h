/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The one question res_state.c asks dyld: was the program built for the autumn 2024 spring update (macOS 15.4) or later.
 * The full private header needs Apple-internal SDK macros; this asks the same of the platform's minimum OS version.
 */
#ifndef _PEAR_RESOLV_DYLD_PRIV_H
#define _PEAR_RESOLV_DYLD_PRIV_H
#include <stdbool.h>
#include <stdint.h>
extern uint32_t dyld_get_program_min_os_version(void);
#define dyld_2024_SU_E_os_versions 0x000f0400u
static inline bool
dyld_program_minos_at_least(uint32_t version)
{
	return dyld_get_program_min_os_version() >= version;
}
#endif
