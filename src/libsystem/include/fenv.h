/* SPDX-License-Identifier: BSD-2-Clause: the little of <fenv.h> the gdtoa sources need (x86_64); Libm is not in this build */
#ifndef PEAR_FENV_H
#define PEAR_FENV_H
#define FE_TONEAREST 0x0000
#define FE_DOWNWARD 0x0400
#define FE_UPWARD 0x0800
#define FE_TOWARDZERO 0x0c00
static inline int fegetround(void) { unsigned int m; __asm__ volatile("stmxcsr %0" : "=m"(m)); return (int)((m >> 3) & 0x0c00); }
#endif
