/* DYLD_INSERT_LIBRARIES test: replaces the system's libcopyfile / libremovefile entry points by ours in ANY process
 * (needs SIP off / a non-platform target).  The build renames our copy of every entry point to pear_<name> (-D flags in the
 * Makefile); the table below makes dyld send every call of <name> to pear_<name>.  The constructor logs to the file named
 * by PEAR_INTERPOSE_LOG (default stderr) and each replacement logs its first call, which proves ours really ran.
 * BSD-2-Clause, pearOS. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <copyfile.h>
#include <removefile.h>

#define LIST(X) X(copyfile) X(fcopyfile) X(copyfile_state_alloc) X(copyfile_state_free) X(copyfile_state_get) X(copyfile_state_set) \
	X(removefile) X(removefileat) X(removefile_state_alloc) X(removefile_state_free) X(removefile_state_get) X(removefile_state_set) X(removefile_cancel)

#define DECL(n) extern typeof(n) pear_##n;
LIST(DECL)

static void note(const char *what) {
	static int seen_mask; static const char *names[32]; int i;
	(void)names; (void)seen_mask; (void)i;
	const char *p = getenv("PEAR_INTERPOSE_LOG");
	FILE *f = p ? fopen(p, "a") : stderr;
	if (f) { fprintf(f, "pear-interpose: %s (pid %d)\n", what, getpid()); if (p) fclose(f); }
}
__attribute__((constructor)) static void init(void) { note("loaded"); }

/* wrappers that log the first call of the two main entry points, then run ours */
static int first_cp, first_rm;
static int w_copyfile(const char *a, const char *b, copyfile_state_t s, copyfile_flags_t f) { if (!first_cp++) note("copyfile -> ours"); return pear_copyfile(a, b, s, f); }
static int w_removefile(const char *p, removefile_state_t s, removefile_flags_t f) { if (!first_rm++) note("removefile -> ours"); return pear_removefile(p, s, f); }

#define INTERPOSE(rep, orig) __attribute__((used)) static struct { const void *r; const void *o; } _ip_##orig __attribute__((section("__DATA,__interpose"))) = { (const void *)(unsigned long)&rep, (const void *)(unsigned long)&orig };
INTERPOSE(w_copyfile, copyfile)
INTERPOSE(w_removefile, removefile)
static int first_f, first_sa, first_rat, first_rsa;
static int w_fcopyfile(int a, int b, copyfile_state_t s, copyfile_flags_t f) { if (!first_f++) note("fcopyfile -> ours"); return pear_fcopyfile(a, b, s, f); }
static copyfile_state_t w_state_alloc(void) { if (!first_sa++) note("copyfile_state_alloc -> ours"); return pear_copyfile_state_alloc(); }
static int w_removefileat(int fd, const char *p, removefile_state_t s, removefile_flags_t f) { if (!first_rat++) note("removefileat -> ours"); return pear_removefileat(fd, p, s, f); }
static removefile_state_t w_rstate_alloc(void) { if (!first_rsa++) note("removefile_state_alloc -> ours"); return pear_removefile_state_alloc(); }
INTERPOSE(w_fcopyfile, fcopyfile)
INTERPOSE(w_state_alloc, copyfile_state_alloc)
INTERPOSE(pear_copyfile_state_free, copyfile_state_free)
INTERPOSE(pear_copyfile_state_get, copyfile_state_get)
INTERPOSE(pear_copyfile_state_set, copyfile_state_set)
INTERPOSE(w_removefileat, removefileat)
INTERPOSE(w_rstate_alloc, removefile_state_alloc)
INTERPOSE(pear_removefile_state_free, removefile_state_free)
INTERPOSE(pear_removefile_state_get, removefile_state_get)
INTERPOSE(pear_removefile_state_set, removefile_state_set)
INTERPOSE(pear_removefile_cancel, removefile_cancel)
