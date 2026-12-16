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

/* Built once for each library of the split layout: PEAR_KERNEL, PEAR_PLATFORM, PEAR_C, PEAR_MALLOC, PEAR_INFO */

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

/* host_priv.defs is generated with the prefix r_ (the MIG routines of the privileged host port); the kernel library exports the plain name */
extern int r_host_reboot(unsigned host_priv, int options);
int host_reboot(unsigned host_priv, int options) { return r_host_reboot(host_priv, options); }
/* vouchers (libdispatch's side of them) do not exist */
int voucher_mach_msg_set(void *m) { (void)m; return 0; }
void voucher_mach_msg_revert(void *s) { (void)s; }
void *voucher_mach_msg_adopt(void *m) { (void)m; return 0; }
int voucher_mach_msg_fill_aux_supported(void) { return 0; }
unsigned voucher_mach_msg_fill_aux(void *a, unsigned n) { (void)a; (void)n; return 0; }
/* one image holds no table of string functions for the kernel library */
void __libkernel_platform_init(const void *f) { (void)f; }

/* the MIG routines of host_priv.defs are generated under the names r_host_get_special_port / r_host_set_special_port (dyld's migshim keeps
 * them apart from the kernel's own); Apple's libsystem_kernel exports the plain names */
extern int r_host_get_special_port(unsigned host_priv, int node, int which, unsigned *port);
extern int r_host_set_special_port(unsigned host_priv, int which, unsigned port);
int host_get_special_port(unsigned host_priv, int node, int which, unsigned *port) { return r_host_get_special_port(host_priv, node, which, port); }
int host_set_special_port(unsigned host_priv, int which, unsigned port) { return r_host_set_special_port(host_priv, which, port); }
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
/* Libc's sys/recv.c and send.c do not build as the plain (cancellable) names here: the same one line each */
extern long recvfrom(int, void *, size_t, int, void *, void *), sendto(int, const void *, size_t, int, const void *, unsigned);
long recv(int s, void *b, size_t n, int f) { return recvfrom(s, b, n, f, 0, 0); }
long send(int s, const void *b, size_t n, int f) { return sendto(s, b, n, f, 0, 0); }
/* os/assumes.c does not compile (os_log): a failed assertion just stops */
void _os_crash(const char *m) { (void)m; __builtin_trap(); }
void _os_crash_msg(const char *m, ...) { (void)m; __builtin_trap(); }
void _os_assert_log(uint64_t code) { (void)code; }
/* creat() as Apple's Libc/compat-43 has it: open for writing, create, truncate (the cancellable $NOCANCEL variant is built by build.sh's variants) */
extern int open(const char *, int, ...);
int creat(const char *path, unsigned short mode) { return open(path, 0x0001 /* O_WRONLY */ | 0x0200 /* O_CREAT */ | 0x0400 /* O_TRUNC */, mode); }
/* Apple's _os_assumes_log (Libc/os/assumes.c) packs an os_log record; there is no os_log here, so the failure goes to stderr (once per call) */
uint64_t _os_assumes_log(uint64_t code)
{
	char b[48]; int n = 0, i; const char *p = "os_assumes: assertion failed, code 0x";
	while (*p) b[n++] = *p++;
	for (i = 60; i >= 0; i -= 4) b[n++] = "0123456789abcdef"[(code >> i) & 15];
	b[n++] = '\n';
	extern long write(int, const void *, unsigned long);
	write(2, b, n);
	return code;
}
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
/* os_log, CrashReporter and notifyd's client are not there */
void os_log_send_and_compose(void) {}
struct crashreporter_annotations_t { const char *message, *message2, *signature, *backtrace; unsigned long long abort_cause; } gCRAnnotations;
uint32_t notify_post(const char *name) { (void)name; return 1000000 /* NOTIFY_STATUS_FAILED */; }
/* launchd's bootstrap_parent() (liblaunch) is not there: daemon() keeps the bootstrap port it has */
int bootstrap_parent(unsigned port, unsigned *parent) { (void)port; (void)parent; return 1102 /* BOOTSTRAP_NOT_PRIVILEGED */; }


/* libc++'s assertion handler (libdyld is C++, there is no libc++ in this build) */
void pear_verbose_abort(const char *f, ...) __asm__("__ZNSt3__122__libcpp_verbose_abortEPKcz");
void pear_verbose_abort(const char *f, ...) { (void)f; abort(); }
/* only Apple's Dyld.framework fills it (introspection of other processes) */
const void *pear_no_introspection(void) __asm__("__Z32dyldFrameworkIntrospectionVtablev");
const void *pear_no_introspection(void) { return 0; }
#endif

#ifdef PEAR_INFO
/* Libinfo's mDNS module needs libsystem_dnssd and mDNSResponder (not ours yet): no such module, Libinfo's search module goes on to the other modules.
 * The ds, muser and darwin_directory modules (opendirectoryd over the XPC pipe) are built; they need libxpc, see tools/split.py */
void *si_module_static_mdns(void) { return 0; }
/* od_debug.c asks libsystem_darwin; a customer system has no internal security policies */
int os_variant_allows_internal_security_policies(const char *subsystem) { (void)subsystem; return 0; }
/* weak: if a root has no libxpc (tools/split.py leaves those modules out unless PEAR_EXTERNAL is set), Libinfo still links and goes on to the files */
__attribute__((weak)) void *si_module_static_ds(void) { return 0; }
__attribute__((weak)) void *si_module_static_muser(void) { return 0; }
__attribute__((weak)) void *si_module_static_darwin_directory(void) { return 0; }
/* notifyd's client and asl are not there: no change notifications (the files are read again), no log.  With PEAR_EXTERNAL (tools/split.py) the real libsystem_notify and libdispatch are there and these stand-ins would hide them (flat lookup) */
#ifndef PEAR_EXTERNAL
uint32_t notify_register_check(const char *n, int *t) { (void)n; if (t) *t = -1; return 1000000; }
uint32_t notify_check(int t, int *c) { (void)t; if (c) *c = 1; return 1000000; }
uint32_t notify_peek(int t, uint32_t *v) { (void)t; if (v) *v = 0; return 1000000; }
#endif
void *asl_new(unsigned t) { (void)t; return 0; }
int asl_set(void *m, const char *k, const char *v) { (void)m; (void)k; (void)v; return 0; }
void asl_free(void *m) { (void)m; }
int asl_log(void *c, void *m, int l, const char *f, ...) { (void)c; (void)m; (void)l; (void)f; return 0; }
#ifndef PEAR_EXTERNAL
/* dispatch_once is libdispatch's: the same contract (a predicate that is ~0 when done), by spinning; not exported as Apple's */
void dispatch_once_f(long *p, void *ctx, void (*fn)(void *))
{
	long v = __atomic_load_n(p, __ATOMIC_ACQUIRE);
	if (v == ~0L) return;
	v = 0;
	if (__atomic_compare_exchange_n(p, &v, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { fn(ctx); __atomic_store_n(p, ~0L, __ATOMIC_RELEASE); }
	else while (__atomic_load_n(p, __ATOMIC_ACQUIRE) != ~0L) usleep(100);
}
/* libdispatch's queues are not there: the asynchronous lookups of si_module.c answer before they return */
void *dispatch_get_global_queue(long priority, unsigned long flags) { (void)priority; (void)flags; return 0; }
struct pear_block { void *isa; int flags, reserved; void (*invoke)(void *); };
static void pear_call(void *b) { ((struct pear_block *)b)->invoke(b); }
void dispatch_once(long *p, void *block) { dispatch_once_f(p, block, pear_call); }
void *dispatch_queue_create(const char *label, void *attr) { (void)label; (void)attr; return 0; }
void *dispatch_queue_attr_make_with_qos_class(void *a, unsigned c, int p) { (void)a; (void)c; (void)p; return 0; }
void dispatch_release(void *o) { (void)o; }
void dispatch_async(void *queue, void *block) { (void)queue; pear_call(block); }
#endif
#endif
