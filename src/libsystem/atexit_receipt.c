/*
 * SPDX-License-Identifier: BSD-2-Clause
 * _atexit_receipt and the exit-time hook of macOS 26.7.2's libsystem_c.  Apple's open source Libc (darwin/atexit_receipt.c) declares
 * _atexit_receipt in libc_private.h ("used by Foundation") and has no body; the behaviour below is written from a disassembly of the
 * 26.7.2 library (docs/development/NO-MAC-ROADMAP.md, "_atexit_receipt").
 *  - _atexit_receipt(): asks the kernel for the process' code signing validation category (csops(0, CS_OPS_VALIDATION_CATEGORY, &c, 4));
 *    if that works and the category is 4, a flag is set.  Returns 0 always.
 *  - exit(0xad) (Apple's exit.c, patched in at build time by tools/build.sh) calls _maybe_call_atexit_receipt_handler() first: when the
 *    flag is set, the active platform is not 6 (Mac Catalyst), the category is still 4 and nobody did it before (an atomic counter), it
 *    dlopens CommerceCore (the App Store receipt framework), looks up "_CKAppStoreSpecialExitHandler" and calls it; that call does not return.
 */
#include <stdbool.h>
#include <stdint.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>

extern int csops(int pid, unsigned int ops, void *useraddr, unsigned long usersize);
extern uint32_t dyld_get_active_platform(void);

#define CS_OPS_VALIDATION_CATEGORY	17
#define PEAR_VALIDATION_CATEGORY_APP_STORE 4
#define PEAR_PLATFORM_MACCATALYST	6

static bool atexit_receipt_enabled;

static bool
category_is_app_store(void)
{
	unsigned int cat = 0;

	return csops(0, CS_OPS_VALIDATION_CATEGORY, &cat, sizeof(cat)) == 0 && cat == PEAR_VALIDATION_CATEGORY_APP_STORE;
}

int
_atexit_receipt(void)
{
	if (category_is_app_store())
		atexit_receipt_enabled = true;
	return 0;
}

void
_maybe_call_atexit_receipt_handler(void)
{
	static int already_did;
	void *h;
	void (*fn)(void);

	if (atexit_receipt_enabled != true || dyld_get_active_platform() == PEAR_PLATFORM_MACCATALYST || !category_is_app_store())
		return;
	if (__atomic_fetch_add(&already_did, 1, __ATOMIC_SEQ_CST) > 0)
		return;
	h = dlopen("/System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Frameworks/CommerceCore.framework/Versions/A/CommerceCore", RTLD_LAZY);
	if (h == NULL)
		return;
	fn = (void (*)(void))dlsym(h, "_CKAppStoreSpecialExitHandler");
	if (fn != NULL) {
		fn();
		__builtin_trap();
	}
}
