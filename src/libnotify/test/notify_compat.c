/* Behaviour diff of the notify(3) client: the same scenarios run against the libsystem_notify that ships with macOS
 * ("system") and against ours (built from upstream/Libnotify, "pear"), both talking to the REAL notifyd of the host.  One
 * library is dlopen-ed by path per run; the LIB lines (not diffed) show which file answered.  The cross scenarios use
 * both at once (register with one library, post with the other) so the wire protocol is checked in both directions.
 * Names carry the pid, so the host's notifyd state of other runs cannot interfere.  BSD-2-Clause, pearOS. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <poll.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <notify.h>

typedef struct {
	uint32_t (*reg_check)(const char *, int *);
	uint32_t (*reg_plain)(const char *, int *);
	uint32_t (*reg_signal)(const char *, int, int *);
	uint32_t (*reg_fd)(const char *, int *, int, int *);
	uint32_t (*reg_port)(const char *, mach_port_t *, int, int *);
	uint32_t (*reg_dispatch)(const char *, int *, dispatch_queue_t, notify_handler_t);
	uint32_t (*check)(int, int *);
	uint32_t (*post)(const char *);
	uint32_t (*cancel)(int);
	uint32_t (*get_state)(int, uint64_t *);
	uint32_t (*set_state)(int, uint64_t);
	uint32_t (*suspend)(int);
	uint32_t (*resume)(int);
	bool (*valid)(int);
	void *h;
} lib_t;

static int load(lib_t *l, const char *path, const char *tag) {
	l->h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (!l->h) { fprintf(stderr, "dlopen %s: %s\n", path, dlerror()); return -1; }
#define S(f, n) l->f = dlsym(l->h, n); if (!l->f) { fprintf(stderr, "%s: no %s\n", tag, n); return -1; }
	S(reg_check, "notify_register_check") S(reg_plain, "notify_register_plain") S(reg_signal, "notify_register_signal")
	S(reg_fd, "notify_register_file_descriptor") S(reg_port, "notify_register_mach_port") S(reg_dispatch, "notify_register_dispatch")
	S(check, "notify_check") S(post, "notify_post") S(cancel, "notify_cancel") S(get_state, "notify_get_state")
	S(set_state, "notify_set_state") S(suspend, "notify_suspend") S(resume, "notify_resume") S(valid, "notify_is_valid_token")
	Dl_info di; if (dladdr(l->post, &di)) printf("LIB %s %s\n", tag, di.dli_fname);
	return 0;
}

static volatile int sig_count;
static void on_sig(int s) { sig_count++; }
static char nm[256];
static const char *name(const char *suffix) { snprintf(nm, sizeof nm, "com.pear.compat.%d.%s", getpid(), suffix); return nm; }
static void ms(int n) { usleep(n * 1000); }

static void single(lib_t *L, lib_t *O) {
	int t, c; uint64_t st;
	printf("== check registration\n");
	printf("  reg_check r=%u\n", L->reg_check(name("a"), &t));
	printf("  valid=%d\n", L->valid(t));
	c = -1; printf("  first check r=%u c=%d\n", L->check(t, &c), c);
	c = -1; printf("  second check r=%u c=%d\n", L->check(t, &c), c);
	printf("  post r=%u\n", L->post(name("a"))); ms(300);
	c = -1; printf("  check after post r=%u c=%d\n", L->check(t, &c), c);
	c = -1; printf("  check again r=%u c=%d\n", L->check(t, &c), c);
	printf("== state\n");
	st = 99; printf("  get r=%u s=%llu\n", L->get_state(t, &st), st);
	printf("  set r=%u\n", L->set_state(t, 0x123456789abcdef0ULL));
	st = 99; printf("  get r=%u s=%llx\n", L->get_state(t, &st), st);
	printf("== suspend / resume / cancel\n");
	printf("  suspend r=%u\n", L->suspend(t));
	printf("  post r=%u\n", L->post(name("a"))); ms(300);
	c = -1; printf("  check while suspended r=%u c=%d\n", L->check(t, &c), c);
	printf("  resume r=%u\n", L->resume(t));
	c = -1; printf("  check after resume r=%u c=%d\n", L->check(t, &c), c);
	printf("  cancel r=%u\n", L->cancel(t));
	printf("  valid after cancel=%d\n", L->valid(t));
	c = -1; printf("  check after cancel r=%u\n", L->check(t, &c));
	printf("  cancel again r=%u\n", L->cancel(t));
	st = 0; printf("  get_state bad token r=%u\n", L->get_state(424242, &st));
	printf("  set_state bad token r=%u\n", L->set_state(424242, 1));
	printf("== bad arguments\n");
	printf("  reg_check NULL name r=%u\n", L->reg_check(NULL, &t));
	printf("  post NULL r=%u\n", L->post(NULL));
	printf("  reg_check empty name r=%u\n", L->reg_check("", &t));
	printf("== plain registration is never 'checked' but cancels\n");
	printf("  plain r=%u\n", L->reg_plain(name("p"), &t)); printf("  cancel r=%u\n", L->cancel(t));
	printf("== signal\n");
	signal(SIGUSR2, on_sig); sig_count = 0;
	printf("  reg_signal r=%u\n", L->reg_signal(name("s"), SIGUSR2, &t));
	L->post(name("s")); ms(500); printf("  signals after 1 post = %d\n", sig_count);
	L->post(name("s")); ms(500); printf("  signals after 2 posts = %d\n", sig_count);
	L->cancel(t); L->post(name("s")); ms(300); printf("  signals after cancel+post = %d\n", sig_count);
	printf("== file descriptor\n");
	{ int fd = -1; printf("  reg_fd r=%u\n", L->reg_fd(name("f"), &fd, 0, &t)); L->post(name("f")); ms(300);
	  struct pollfd p = { fd, POLLIN, 0 }; int pr = poll(&p, 1, 1000); int val = -1; ssize_t n = pr > 0 ? read(fd, &val, 4) : -1;
	  printf("  poll=%d read=%zd token_matches=%d\n", pr, n, n == 4 && (int)__builtin_bswap32(val) == t); L->cancel(t); close(fd); }
	printf("== mach port\n");
	{ mach_port_t port = MACH_PORT_NULL; printf("  reg_port r=%u\n", L->reg_port(name("m"), &port, 0, &t)); L->post(name("m"));
	  struct { mach_msg_header_t h; mach_msg_trailer_t tr; } m; memset(&m, 0, sizeof m);
	  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 1000, MACH_PORT_NULL);
	  printf("  recv kr=%d size=%u id_is_token=%d\n", kr, kr ? 0 : m.h.msgh_size, !kr && (int)m.h.msgh_id == t); L->cancel(t); }
	printf("== dispatch\n");
	{ __block int hits = 0; dispatch_queue_t q = dispatch_queue_create("pear.compat", NULL);
	  printf("  reg_dispatch r=%u\n", L->reg_dispatch(name("d"), &t, q, ^(int tok) { hits++; }));
	  L->post(name("d")); ms(500); L->post(name("d")); ms(500);
	  printf("  handler hits=%d\n", hits); L->cancel(t); L->post(name("d")); ms(300); printf("  hits after cancel=%d\n", hits); }
	printf("== two registrations of one name, one post\n");
	{ int t1, t2; L->reg_check(name("two"), &t1); L->reg_check(name("two"), &t2); int c1 = -1, c2 = -1; L->check(t1, &c1); L->check(t2, &c2);
	  L->post(name("two")); ms(300); c1 = c2 = -1; L->check(t1, &c1); L->check(t2, &c2); printf("  both see it: %d %d\n", c1, c2); L->cancel(t1); L->cancel(t2); }
	printf("== state is per name, shared by registrations\n");
	{ int t1, t2; uint64_t s = 0; L->reg_check(name("sh"), &t1); L->reg_check(name("sh"), &t2); L->set_state(t1, 77); L->get_state(t2, &s); printf("  state via other token=%llu\n", s); L->cancel(t1); L->cancel(t2); }
	if (O) {
		printf("== cross: register with this library, post with the other (both directions of the protocol)\n");
		int t1; int c;
		L->reg_check(name("x"), &t1); c = -1; L->check(t1, &c);
		O->post(name("x")); ms(500); c = -1; printf("  other posts, this checks r=%u c=%d\n", L->check(t1, &c), c);
		uint64_t s = 0;
		L->set_state(t1, 4242); int t2; O->reg_check(name("x"), &t2); L->get_state(t1, &s); printf("  state set by this lib, read by this lib=%llu\n", s);
		s = 0; printf("  state read by the other lib r=%u s=%llu\n", O->get_state(t2, &s), s);
		L->cancel(t1); O->cancel(t2);
	}
}

int main(int argc, char **argv) {
	int pear = argc > 1 && !strcmp(argv[1], "pear");
	lib_t sys, ours; int cross = argc > 2 && !strcmp(argv[2], "cross");
	char p[1100], cwd[900]; getcwd(cwd, sizeof cwd); snprintf(p, sizeof p, "%s/libnotify_pear.dylib", cwd);
	if (load(&sys, "/usr/lib/system/libsystem_notify.dylib", "system")) return 2;
	if (pear) { if (load(&ours, p, "pear")) return 2; }
	setvbuf(stdout, NULL, _IOLBF, 0);
	single(pear ? &ours : &sys, (cross && pear) ? &sys : NULL);
	return 0;
}
