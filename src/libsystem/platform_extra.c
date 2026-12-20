/*
 * SPDX-License-Identifier: BSD-2-Clause
 * What libsystem_platform of macOS 26.7.2 exports on x86_64 and Apple's open source libplatform has no source for.  Written from a disassembly of
 * the 26.7.2 library (see docs/development/NO-MAC-ROADMAP.md).
 *  - memmove_sse_np, memset_sse_np, bzero_sse_np, memset_pattern{4,8,16}_sse_np: string_x86.h says they "have the same behavior as their
 *    original functions", only that SSE is used instead of the best implementation; here they call the originals.
 *  - fls (the x86_64 library has it in assembly, ffsl is the same code as ffsll).
 *  - __no_overread_variant_setup: libdyld runs it with the environment; "1" in LIBPLATFORM_NO_OVERREAD turns the flag on.  Apple's string
 *    functions pick their NoOverread variant from it; ours have one implementation, so the flag is only kept.
 */
#include <string.h>
#include <strings.h>
#include <stddef.h>

void *memmove_sse_np(void *dst, const void *src, size_t len) { return memmove(dst, src, len); }
void *memset_sse_np(void *b, int c, size_t len) { return memset(b, c, len); }
void bzero_sse_np(void *b, size_t len) { bzero(b, len); }
void memset_pattern4_sse_np(void *b, const void *p, size_t len) { memset_pattern4(b, p, len); }
void memset_pattern8_sse_np(void *b, const void *p, size_t len) { memset_pattern8(b, p, len); }
void memset_pattern16_sse_np(void *b, const void *p, size_t len) { memset_pattern16(b, p, len); }

int fls(int mask) { return mask == 0 ? 0 : 32 - __builtin_clz((unsigned)mask); }

extern const char *_simple_getenv(const char *envp[], const char *var);
int __no_overread_variant_enabled;

void
__no_overread_variant_setup(const char *envp[])
{
	const char *v = _simple_getenv(envp, "LIBPLATFORM_NO_OVERREAD");

	if (v != NULL && v[0] == '1' && v[1] == 0)
		__no_overread_variant_enabled = 1;
}
