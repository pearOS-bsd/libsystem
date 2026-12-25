/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_trial: the experiment factors of a process, in the environment variable __TRIFactors (space separated).
 * Written from the disassembly of the library of macOS 26.7.2 (x86_64).
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

char *getenv_copy_np(const char *);

#define ROOM	0x800
const size_t MAX_FACTOR_STRING_LENGTH = ROOM;

bool
_os_trial_factor_get_bool_impl(const char *search_true, const char *search_false, bool fallback)
{
	assert(search_true);
	assert(search_false);
	char *factors = getenv_copy_np("__TRIFactors");

	if (factors == NULL)
		return fallback;
	bool r = strnstr(factors, search_true, ROOM) != NULL || (fallback && strnstr(factors, search_false, ROOM) == NULL);
	free(factors);
	return r;
}

long
_os_trial_factor_get_long_impl(const char *search_prefix, long fallback)
{
	assert(search_prefix);
	size_t n = strnlen(search_prefix, ROOM);
	char *factors, *p;
	long r = fallback;

	if (n >= ROOM || (factors = getenv_copy_np("__TRIFactors")) == NULL)
		return fallback;
	if ((p = strnstr(factors, search_prefix, ROOM)) != NULL && (size_t)(p + n - factors) < ROOM) {
		p += n;
		/* (the value is not empty) */
		if ((p[0] & 0xdf) != 0) {
			errno = 0;
			long long v = strtoll(p, NULL, 10);
			if ((v != 0 || errno != EINVAL) && errno != ERANGE)
				r = (long)v;
		}
	}
	free(factors);
	return r;
}

bool
_os_trial_factor_has_impl(const char *search_string)
{
	assert(search_string);
	size_t n = strnlen(search_string, ROOM);
	char *factors, *p;

	if (n >= ROOM || (factors = getenv_copy_np("__TRIFactors")) == NULL)
		return false;
	p = strnstr(factors, search_string, ROOM);
	bool r = p != NULL && (p[n] & 0xdf) == 0;
	free(factors);
	return r;
}

const double libsystem_trialVersionNumber = 474.2;
const char libsystem_trialVersionString[] = "@(#)PROGRAM:libsystem_trial  PROJECT:trial (pearOS)\n";
