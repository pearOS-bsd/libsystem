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

/* Built once for each library of the split layout: PEAR_KERNEL, PEAR_PLATFORM, PEAR_C, PEAR_MALLOC */

#ifdef PEAR_KERNEL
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

/* vouchers (libdispatch's side of them) do not exist */
int voucher_mach_msg_set(void *m) { (void)m; return 0; }
void voucher_mach_msg_revert(void *s) { (void)s; }
void *voucher_mach_msg_adopt(void *m) { (void)m; return 0; }
int voucher_mach_msg_fill_aux_supported(void) { return 0; }
unsigned voucher_mach_msg_fill_aux(void *a, unsigned n) { (void)a; (void)n; return 0; }
/* one image holds no table of string functions for the kernel library */
void __libkernel_platform_init(const void *f) { (void)f; }
/* mach/error_codes.c needs IOKit's headers: mach_error_string has no texts */
char _mach_errors[64 * 1024];
#endif

#ifdef PEAR_MALLOC
/* no nano zone */
void nanov2_init(void) {}
void nanov2_configure(void) {}
void nanov2_forked_zone(void *z) { (void)z; }
void *nanov2_create_zone(void *helper) { return helper; }
#endif

#ifdef PEAR_PLATFORM
int ffs(int v) { return __builtin_ffs(v); }
int flsl(long v) { return v ? 64 - __builtin_clzl((unsigned long)v) : 0; }
char *index(const char *s, int c) { return strchr(s, c); }
void explicit_bzero(void *p, size_t n) { memset(p, 0, n); __asm__ volatile("" : : "r"(p) : "memory"); }
#endif

#ifdef PEAR_C
/* os/assumes.c does not compile (os_log): a failed assertion just stops */
void _os_crash(const char *m) { (void)m; __builtin_trap(); }
void _os_crash_msg(const char *m, ...) { (void)m; __builtin_trap(); }
void _os_assert_log(uint64_t code) { (void)code; }
/* arc4random.c needs corecrypto's generator: the kernel's entropy on every call */
void arc4random_buf(void *p, size_t n)
{
	while (n) { size_t k = n > 256 ? 256 : n; if (getentropy(p, k)) abort(); p = (char *)p + k; n -= k; }
}
void _arc4_fork_child(void) {}	/* no generator state of its own */
uint32_t arc4random(void) { uint32_t v; arc4random_buf(&v, sizeof v); return v; }
uint32_t arc4random_uniform(uint32_t upper)
{
	if (upper < 2) return 0;
	uint32_t r, min = -upper % upper;
	do r = arc4random(); while (r < min);
	return r % upper;
}
/* the user and group database is Libinfo (libsystem_info), not built yet: nothing is found */
/* if_nametoindex is Libinfo's too: no interface has a name (inet_pton's "%scope" suffix then needs a number) */
unsigned if_nametoindex(const char *n) { (void)n; errno = ENXIO; return 0; }
void *getpwnam(const char *n) { (void)n; return 0; }
void *getpwuid(uint32_t u) { (void)u; return 0; }
void *getgrnam(const char *n) { (void)n; return 0; }
int getgrouplist(const char *n, int g, int *groups, int *count) { (void)n; if (*count < 1) return -1; groups[0] = g; *count = 1; return 0; }
int32_t getgroupcount(const char *n, unsigned g) { (void)n; (void)g; return 1; }
/* os_log, CrashReporter and notifyd's client are not there */
void os_log_send_and_compose(void) {}
struct crashreporter_annotations_t { const char *message, *message2, *signature, *backtrace; unsigned long long abort_cause; } gCRAnnotations;
uint32_t notify_post(const char *name) { (void)name; return 1000000 /* NOTIFY_STATUS_FAILED */; }
/* launchd's bootstrap_parent() (liblaunch) is not there: daemon() keeps the bootstrap port it has */
int bootstrap_parent(unsigned port, unsigned *parent) { (void)port; (void)parent; return 1102 /* BOOTSTRAP_NOT_PRIVILEGED */; }

/* from Libm, not built yet */
int __fpclassifyd(double d) { return __builtin_fpclassify(1 /* FP_NAN */, 2 /* FP_INFINITE */, 4 /* FP_NORMAL */, 5 /* FP_SUBNORMAL */, 3 /* FP_ZERO */, d); }
int __fpclassify(long double d) { return __builtin_fpclassify(1, 2, 4, 5, 3, d); }
/* used by strtod: rounded through the x87 extended format, not exactly the fused result in every case */
double fma(double a, double b, double c) { return (double)((long double)a * b + c); }

/* libc++'s assertion handler (libdyld is C++, there is no libc++ in this build) */
void pear_verbose_abort(const char *f, ...) __asm__("__ZNSt3__122__libcpp_verbose_abortEPKcz");
void pear_verbose_abort(const char *f, ...) { (void)f; abort(); }
/* only Apple's Dyld.framework fills it (introspection of other processes) */
const void *pear_no_introspection(void) __asm__("__Z32dyldFrameworkIntrospectionVtablev");
const void *pear_no_introspection(void) { return 0; }
#endif
