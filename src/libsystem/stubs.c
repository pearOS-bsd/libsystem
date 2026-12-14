/*
 * SPDX-License-Identifier: BSD-2-Clause
 * What has no open source, or is not built in milestone M1 (docs: NO-MAC-ROADMAP.md lists every one).  A stub says "not available"; it never pretends to work.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

/* Libc's arc4random.c does not compile against this header tree yet: the kernel's entropy on every call */
void arc4random_buf(void *p, size_t n)
{
	while (n) { size_t k = n > 256 ? 256 : n; if (getentropy(p, k)) abort(); p = (char *)p + k; n -= k; }
}
uint32_t arc4random(void) { uint32_t v; arc4random_buf(&v, sizeof v); return v; }
uint32_t arc4random_uniform(uint32_t upper)
{
	if (upper < 2) return 0;
	uint32_t r, min = -upper % upper;
	do r = arc4random(); while (r < min);
	return r % upper;
}

/* os/assumes.c is not built (os_log): a failed assertion just stops */
void _os_crash(const char *m) { (void)m; __builtin_trap(); }
void _os_crash_msg(const char *m, ...) { (void)m; __builtin_trap(); }

/* mach_vm_reclaim (deferred reclaim ring) is not built: libmalloc's xzone allocator is told it is not there (KERN_NOT_SUPPORTED) */
#define NS 46
int mach_vm_reclaim_ring_allocate(void *a, unsigned b, unsigned c) { (void)a; (void)b; (void)c; return NS; }
int mach_vm_reclaim_ring_resize(void *a, unsigned b) { (void)a; (void)b; return NS; }
int mach_vm_reclaim_ring_capacity(void *a, unsigned *b) { (void)a; if (b) *b = 0; return NS; }
int mach_vm_reclaim_ring_flush(void *a, unsigned b) { (void)a; (void)b; return NS; }
unsigned mach_vm_reclaim_round_capacity(unsigned c) { return c; }
int mach_vm_reclaim_try_enter(void) { return NS; }
int mach_vm_reclaim_try_cancel(void) { return NS; }
int mach_vm_reclaim_query_state(void) { return NS; }
int mach_vm_reclaim_is_reusable(int s) { (void)s; return 0; }
int mach_vm_reclaim_update_kernel_accounting(void *a) { (void)a; return NS; }

/* no voucher, no nano zone, no QoS clamp */
int posix_spawnattr_set_qos_clamp_np(void *a, uint64_t c) { (void)a; (void)c; return ENOTSUP; }
int posix_spawnattr_get_qos_clamp_np(void *a, uint64_t *c) { (void)a; (void)c; return ENOTSUP; }
int _kernelrpc_mach_voucher_extract_attr_recipe(void) { return NS; }
void nanov2_init(void) {}
void nanov2_configure(void) {}
void nanov2_forked_zone(void *z) { (void)z; }
void *nanov2_create_zone(void *helper) { return helper; }

/* os_log and CrashReporter are not there */
void os_log_send_and_compose(void) {}
struct crashreporter_annotations_t { const char *message, *message2, *signature, *backtrace; unsigned long long abort_cause; } gCRAnnotations;
void __chk_init(void) {}

/* from Libm and Libc's string directory, not built yet */
int __fpclassifyd(double d) { return __builtin_fpclassify(1 /* FP_NAN */, 2 /* FP_INFINITE */, 4 /* FP_NORMAL */, 5 /* FP_SUBNORMAL */, 3 /* FP_ZERO */, d); }
int __fpclassify(long double d) { return __builtin_fpclassify(1, 2, 4, 5, 3, d); }
int ffs(int v) { return __builtin_ffs(v); }
int flsl(long v) { return v ? 64 - __builtin_clzl((unsigned long)v) : 0; }
void explicit_bzero(void *p, size_t n) { memset(p, 0, n); __asm__ volatile("" : : "r"(p) : "memory"); }

/* libc++'s assertion handler (libdyld is C++, there is no libc++ in this build) */
void pear_verbose_abort(const char *f, ...) __asm__("__ZNSt3__122__libcpp_verbose_abortEPKcz");
void pear_verbose_abort(const char *f, ...) { (void)f; abort(); }

/* one image holds libplatform and libsystem_kernel: no table of string functions has to be handed to the kernel library */
void __libkernel_platform_init(const void *f) { (void)f; }
/* mach/error_codes.c needs IOKit's headers: mach_error_string has no texts */
char _mach_errors[64 * 1024];
/* only Apple's Dyld.framework fills it (introspection of other processes) */
const void *pear_no_introspection(void) __asm__("__Z32dyldFrameworkIntrospectionVtablev");
const void *pear_no_introspection(void) { return 0; }
/* vouchers (libdispatch's side of them) do not exist */
int voucher_mach_msg_set(void *m) { (void)m; return 0; }
void voucher_mach_msg_revert(void *s) { (void)s; }
void *voucher_mach_msg_adopt(void *m) { (void)m; return 0; }
int voucher_mach_msg_fill_aux_supported(void) { return 0; }
unsigned voucher_mach_msg_fill_aux(void *a, unsigned n) { (void)a; (void)n; return 0; }
/* used by strtod; Libm is not built: rounded through the x87 extended format, not exactly the fused result in every case */
double fma(double a, double b, double c) { return (double)((long double)a * b + c); }
