/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The initializer of our libSystem.B.dylib.  dyld runs it before any other; the order of the calls is the one of Apple's
 * Libsystem/init.c (apple-oss-distributions/Libsystem, read for the order, not copied).  libdispatch_init and _libxpc_initializer run when
 * libdispatch and libxpc are re-exported (tools/umbrella.sh), as are the sanitizers, libsystem_trace,
 * libsystem_secinit, libsystem_containermanager and libsystem_darwin when they are there.  Not started yet:
 * __malloc_late_init.
 */
#include <stddef.h>
#include <stdlib.h>
#include <pthread.h>
#include <dlfcn.h>
#include <_libc_init.h>

struct ProgramVars;

/* the two tables as libsyscall (_libkernel_init.h) and libpthread (imports_internal.h) declare them; fields we do not fill are NULL */
typedef struct mach_msg_aux_header mach_msg_aux_header_t;
#include "_libkernel_init.h"
struct _libpthread_functions {
	unsigned long version;
	void (*exit)(int);
	void *(*malloc)(size_t);
	void (*free)(void *);
};

extern void __libkernel_init(const struct _libkernel_functions *, const char *envp[], const char *apple[], const struct ProgramVars *);
extern void __libplatform_init(void *, const char *envp[], const char *apple[], const struct ProgramVars *);
extern void __no_overread_variant_setup(const char *envp[]);	/* src/libsystem/platform_extra.c: 26.7.2 calls it at the end of __libplatform_init */
extern int __pthread_init(const struct _libpthread_functions *, const char *envp[], const char *apple[], const struct ProgramVars *);
extern void __pthread_late_init(const char *envp[], const char *apple[], const struct ProgramVars *);
extern void __malloc_init(const char *apple[]);
extern void _dyld_initializer(void);
extern void _pthread_exit_if_canceled(int);
extern void _pthread_clear_qos_tsd(mach_port_t);

/* fork(): Libc calls these three around the system call (the libraries of this build that have something to redo in the child) */
extern void _pthread_atfork_prepare_handlers(void), _pthread_atfork_parent_handlers(void), _pthread_atfork_child_handlers(void);
extern void _pthread_atfork_prepare(void), _pthread_atfork_parent(void), _pthread_atfork_child(void);
extern void _malloc_fork_prepare(void), _malloc_fork_parent(void), _malloc_fork_child(void);
extern void _libc_fork_child(void), _mach_fork_child(void);
extern void _dyld_atfork_prepare(void), _dyld_atfork_parent(void), _dyld_fork_child(void);

/* libdispatch and libxpc, re-exported by libSystem.B (tools/umbrella.sh); weak, so that a libSystem built without them still loads */
extern void libdispatch_init(void) __attribute__((weak_import));
extern void _libxpc_initializer(void) __attribute__((weak_import));
extern void dispatch_atfork_prepare(void) __attribute__((weak_import)), dispatch_atfork_parent(void) __attribute__((weak_import)), dispatch_atfork_child(void) __attribute__((weak_import));
extern void xpc_atfork_prepare(void) __attribute__((weak_import)), xpc_atfork_parent(void) __attribute__((weak_import)), xpc_atfork_child(void) __attribute__((weak_import));

/* the libraries of the initializer that are not open source (src/closed), weak for the same reason */
extern void _sanitizers_init(const char *envp[]) __attribute__((weak_import));
extern void _libtrace_init(void) __attribute__((weak_import)), _libtrace_fork_child(void) __attribute__((weak_import));
extern void _libsecinit_initializer(void) __attribute__((weak_import));
extern void _container_init(const char *envp[]) __attribute__((weak_import));
extern void __libdarwin_init(const char *envp[], const char *apple[], const struct ProgramVars *) __attribute__((weak_import));
/* libsystem_coreservices: confstr(3) asks it for the _CS_DARWIN_USER_* directories, through the pointer Libc is given here */
extern char *_dirhelper(int, char *, size_t) __attribute__((weak_import));

static void atfork_prepare(unsigned int flags, ...)
{
	(void)flags;
	_pthread_atfork_prepare_handlers(); if (xpc_atfork_prepare) xpc_atfork_prepare(); if (dispatch_atfork_prepare) dispatch_atfork_prepare(); _dyld_atfork_prepare(); _malloc_fork_prepare(); _pthread_atfork_prepare();
}
static void atfork_parent(unsigned int flags, ...)
{
	(void)flags;
	_pthread_atfork_parent(); _malloc_fork_parent(); _dyld_atfork_parent(); if (dispatch_atfork_parent) dispatch_atfork_parent(); if (xpc_atfork_parent) xpc_atfork_parent(); _pthread_atfork_parent_handlers();
}
static void atfork_child(unsigned int flags, ...)
{
	(void)flags;
	_mach_fork_child(); _pthread_atfork_child(); _malloc_fork_child(); _dyld_fork_child(); if (dispatch_atfork_child) dispatch_atfork_child(); if (xpc_atfork_child) xpc_atfork_child(); if (_libtrace_fork_child) _libtrace_fork_child(); _pthread_atfork_child_handlers();
}

__attribute__((constructor))
static void
libSystem_initializer(int argc, const char *argv[], const char *envp[], const char *apple[], const struct ProgramVars *vars)
{
	static const struct _libkernel_functions kernel_funcs = {
		.version = 3,
		.dlsym = dlsym,
		.malloc = malloc,
		.free = free,
		.realloc = realloc,
		._pthread_exit_if_canceled = _pthread_exit_if_canceled,
		.pthread_clear_qos_tsd = _pthread_clear_qos_tsd,
	};
	static const struct _libpthread_functions pthread_funcs = { .version = 2, .exit = exit, .malloc = malloc, .free = free };
	static const struct _libc_functions libc_funcs = { .version = 2, .dirhelper = _dirhelper, .atfork_prepare_v2 = atfork_prepare, .atfork_parent_v2 = atfork_parent, .atfork_child_v2 = atfork_child };

	(void)argc; (void)argv;
	__libkernel_init(&kernel_funcs, envp, apple, vars);
	__libplatform_init(NULL, envp, apple, vars);
	__no_overread_variant_setup(envp);
	__pthread_init(&pthread_funcs, envp, apple, vars);
	_libc_initializer(&libc_funcs, envp, apple, vars);
	__malloc_init(apple);
	_dyld_initializer();
	if (_sanitizers_init) _sanitizers_init(envp);
	__pthread_late_init(envp, apple, vars);
	if (libdispatch_init) libdispatch_init();	/* Apple's order: dispatch after libpthread's late init, then libxpc */
	if (_libxpc_initializer) _libxpc_initializer();
	if (_libtrace_init) _libtrace_init();
	if (_libsecinit_initializer) _libsecinit_initializer();
	if (_container_init) _container_init(envp);
	if (__libdarwin_init) __libdarwin_init(envp, apple, vars);
}
