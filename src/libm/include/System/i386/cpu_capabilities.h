/* SPDX-License-Identifier: BSD-2-Clause
 * The two constants of <System/i386/cpu_capabilities.h> that Libm's x86_64 assembler files use (nearbyint, nearbyintf): the capability word
 * the kernel keeps in the comm page, and its SSE4.1 bit.  Ours; the values are the ABI (the layout of the comm page, observed on a Mac). */
#define _COMM_PAGE_CPU_CAPABILITIES 0x00007fffffe00020
#define kHasSSE4_1 0x00000400
