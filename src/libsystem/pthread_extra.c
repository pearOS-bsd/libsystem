/*
 * SPDX-License-Identifier: BSD-2-Clause
 * _pthread_mutex_enable_legacy_mode of macOS 26.7.2's libsystem_pthread: its code is one store, a byte set to 1 (the variable the 26.7.2
 * library calls _pthread_mutex_sig_fast).  Apple's open source libpthread (the one tools/build.sh builds) still signs every normal fast mutex
 * with a constant and has no such variable, so the byte is kept and nothing reads it: a program that asks for legacy mode gets the
 * behaviour of the open source library (see docs/development/NO-MAC-ROADMAP.md).
 */
#include <stdbool.h>

bool _pthread_mutex_sig_fast_legacy;

void
_pthread_mutex_enable_legacy_mode(void)
{
	_pthread_mutex_sig_fast_legacy = true;
}
