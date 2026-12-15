/* DYLD_INSERT_LIBRARIES test: sends every notify(3) call of ANY process to ours.  The build renames our copy of each entry point to
 * pear_<name> (-D flags in the Makefile); this table makes dyld route <name> to pear_<name>.  The first call of the main entry
 * points is logged to the file named by PEAR_INTERPOSE_LOG, which proves ours ran.  The wrappers forward six integer
 * argument registers, which covers every notify_* function (at most 4 integer arguments).  BSD-2-Clause, pearOS. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdint.h>

#define ALL(X) X(notify_cancel) X(notify_check) X(notify_dump_status) X(notify_get_event) X(notify_get_state) X(notify_is_valid_token) \
	X(notify_monitor_file) X(notify_peek) X(notify_post) X(notify_register_check) X(notify_register_dispatch) \
	X(notify_register_file_descriptor) X(notify_register_mach_port) X(notify_register_plain) X(notify_register_signal) \
	X(notify_resume) X(notify_resume_pid) X(notify_set_options) X(notify_set_state) X(notify_simple_post) X(notify_suspend) \
	X(notify_suspend_pid) X(_notify_fork_child)
#define DECL(n) extern void pear_##n(void); extern void n(void);
ALL(DECL)

static void note(const char *what) {
	const char *p = getenv("PEAR_INTERPOSE_LOG"); FILE *f = p ? fopen(p, "a") : stderr;
	if (f) { fprintf(f, "pear-interpose: %s (pid %d)\n", what, getpid()); if (p) fclose(f); }
}
__attribute__((constructor)) static void init(void) { note("loaded"); }

typedef uint32_t (*fn6)(long, long, long, long, long, long);
#define WRAP(n) static int seen_##n; static uint32_t w_##n(long a, long b, long c, long d, long e, long f) { \
	if (!seen_##n++) note(#n " -> ours"); return ((fn6)pear_##n)(a, b, c, d, e, f); }
WRAP(notify_post) WRAP(notify_check) WRAP(notify_register_check) WRAP(notify_register_plain) WRAP(notify_register_dispatch)
WRAP(notify_register_signal) WRAP(notify_register_file_descriptor) WRAP(notify_register_mach_port) WRAP(notify_get_state) WRAP(notify_set_state) WRAP(notify_cancel)

#define IP(rep, orig) __attribute__((used)) static struct { const void *r; const void *o; } _ip_##orig __attribute__((section("__DATA,__interpose"))) = { (const void *)(unsigned long)&rep, (const void *)(unsigned long)&orig };
#define IPW(n) IP(w_##n, n)
#define IPP(n) IP(pear_##n, n)
IPW(notify_post) IPW(notify_check) IPW(notify_register_check) IPW(notify_register_plain) IPW(notify_register_dispatch)
IPW(notify_register_signal) IPW(notify_register_file_descriptor) IPW(notify_register_mach_port) IPW(notify_get_state) IPW(notify_set_state) IPW(notify_cancel)
IPP(notify_dump_status) IPP(notify_get_event) IPP(notify_is_valid_token) IPP(notify_monitor_file) IPP(notify_peek) IPP(notify_resume)
IPP(notify_resume_pid) IPP(notify_set_options) IPP(notify_simple_post) IPP(notify_suspend) IPP(notify_suspend_pid) IPP(_notify_fork_child)
