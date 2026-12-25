/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The closed libraries we wrote, called through dlsym so that the same program runs against Apple's and ours:
 *   closed_test featureflags|secinit|sanitizers|coreservices LIBRARY
 * test/closed.sh builds ours, runs both and compares the lines.
 */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

typedef void *xpc_object_t;
extern xpc_object_t xpc_create_from_plist(const void *, size_t);
extern bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));

static void *lib;

static void *
sym(const char *name)
{
	void *p = dlsym(lib, name);
	if (p == NULL) {
		printf("missing %s\n", name);
		exit(1);
	}
	return p;
}

static xpc_object_t
plist(const char *path)
{
	static char buf[1 << 20];
	int fd = open(path, O_RDONLY);
	ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(buf));
	if (fd >= 0)
		close(fd);
	return n <= 0 ? NULL : xpc_create_from_plist(buf, n);
}

/* every flag that the system's Domain plists name, plus two that none does */
static void
featureflags(void)
{
	bool (*enabled)(const char *, const char *) = sym("_os_feature_enabled_impl");
	bool (*simple)(const char *, const char *, bool) = sym("_os_feature_enabled_simple_impl");
	static const char dir[] = "/System/Library/FeatureFlags/Domain";
	DIR *d = opendir(dir);
	struct dirent *e;
	__block int total = 0, on = 0;

	while (d != NULL && (e = readdir(d)) != NULL) {
		char path[1024], *dot = strstr(e->d_name, ".plist");
		if (dot == NULL)
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
		xpc_object_t p = plist(path);
		if (p == NULL)
			continue;
		*dot = 0;
		const char *domain = e->d_name;
		xpc_dictionary_apply(p, ^bool(const char *flag, xpc_object_t v) {
			bool a = enabled(domain, flag), b = simple(domain, flag, false), c = simple(domain, flag, true);
			total++;
			on += a;
			printf("%s/%s %d %d %d\n", domain, flag, a, b, c);
			return true;
		});
	}
	printf("flags %d on %d\n", total, on);
	printf("none %d %d %d\n", enabled("pear_no_domain", "pear_no_flag"),
	    simple("pear_no_domain", "pear_no_flag", false), simple("pear_no_domain", "pear_no_flag", true));
}

static void
secinit(void)
{
	int (*link)(const void *, const char *, const char *, xpc_object_t *) = sym("libsecinit_fileoperation_symlink");
	int (*save)(const void *, const char *, const char *, xpc_object_t *) = sym("libsecinit_fileoperation_save");
	int (*attr)(const void *, const char *, xpc_object_t, xpc_object_t *) = sym("libsecinit_fileoperation_set_attributes");
	static char auth[32], longname[1100];
	xpc_object_t err = (xpc_object_t)1;

	memset(longname, 'a', sizeof(longname) - 1);
	printf("symlink %d %d %d %d\n", link(NULL, "/a", "/b", &err), link(auth, NULL, "/b", &err),
	    link(auth, "", "/b", &err), link(auth, "/a", longname, &err));
	printf("error %p\n", err);
	printf("save %d %d\n", save(auth, "/a", NULL, NULL), save(auth, "/a", "", NULL));
	printf("attributes %d %d %d\n", attr(NULL, "/a", NULL, NULL), attr(auth, NULL, NULL, NULL),
	    attr(auth, longname, NULL, NULL));
	sym("_libsecinit_initializer");
}

static void
sanitizers(void)
{
	static char buf[64], copy[64];
	void *(*cpy)(void *, const void *, size_t) = sym("__asan_abi_memcpy");
	void *(*set)(void *, int, size_t) = sym("__asan_abi_memset");
	int (*zero1)(const void *, size_t);

	set(buf, 'x', 63);
	cpy(copy, buf, 64);
	printf("mem %zu\n", strlen(copy));
	static const char *const q[] = { "__asan_abi_region_is_poisoned", "__asan_abi_address_is_poisoned",
	    "__asan_abi_load_cxx_array_cookie", "__asan_abi_get_current_fake_stack", "__asan_abi_addr_is_in_fake_stack",
	    "__asan_abi_stack_malloc_n", "__asan_abi_stack_malloc_always_n", "__asan_report_present",
	    "__asan_get_report_pc", "__asan_get_report_address", "__asan_get_report_access_size",
	    "__asan_get_report_description" };
	for (size_t i = 0; i < sizeof(q) / sizeof(q[0]); i++) {
		zero1 = sym(q[i]);
		printf("%s %d\n", q[i], zero1(buf, 8) != 0);
	}
	static const char *const v[] = { "__asan_abi_load_n", "__asan_abi_store_n", "__asan_abi_poison_memory_region",
	    "__asan_abi_unpoison_memory_region", "__asan_abi_handle_no_return", "__asan_abi_init" };
	for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++)
		((void (*)(const void *, size_t))sym(v[i]))(buf, 8);
	printf("done\n");
}

static void
show(const char *what, const char *r)
{
	printf("%s %s %d\n", what, r != NULL ? r : "(null)", r != NULL ? 0 : errno);
}

static void
coreservices(void)
{
	char *(*dirhelper)(int, char *, size_t) = sym("_dirhelper");
	char *(*local)(uid_t, int, char *, size_t) = sym("__user_local_dirname");
	char *(*rel)(uid_t, int, const char *, char *, size_t) = sym("__user_relative_dirname");
	char *(*make)(int, const char *, char *, size_t) = sym("_dirhelper_relative");
	char *(*get)(void) = sym("_get_user_dir_suffix");
	bool (*put)(const char *) = sym("_set_user_dir_suffix");
	char path[1024], label[64];

	for (int w = 0; w < 5; w++) {
		errno = 0;
		snprintf(label, sizeof(label), "dirhelper %d", w);
		show(label, dirhelper(w, path, sizeof(path)));
		snprintf(label, sizeof(label), "local %d", w);
		errno = 0;
		show(label, local(getuid(), w, path, sizeof(path)));
	}
	show("small", dirhelper(1, path, 10));
	static const char *const volumes[] = { "/", "/private/var/tmp", "/dev", "/no/such/volume" };
	for (int i = 0; i < 4; i++)
		for (int w = 0; w < 4; w++) {
			snprintf(label, sizeof(label), "relative %s %d", volumes[i], w);
			errno = 0;
			show(label, rel(0, w, volumes[i], path, sizeof(path)));
			snprintf(label, sizeof(label), "make %s %d", volumes[i], w);
			errno = 0;
			show(label, make(w, volumes[i], path, sizeof(path)));
		}
	show("suffix", get());
	printf("set slash %d\n", put("a/b"));
	printf("set up %d\n", put("../"));
	printf("set %d\n", put("pear.closed.test"));
	show("suffix", get());
	show("env", getenv("DIRHELPER_USER_DIR_SUFFIX"));
	errno = 0;
	show("dirhelper 1 suffix", dirhelper(1, path, sizeof(path)));
	show("tmpdir", getenv("TMPDIR"));
	printf("unset %d\n", put(NULL));
	show("suffix", get());
}

int
main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} tests[] = { { "featureflags", featureflags }, { "secinit", secinit }, { "sanitizers", sanitizers },
	    { "coreservices", coreservices } };

	if (argc < 3 || (lib = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL | RTLD_FIRST)) == NULL) {
		printf("usage: %s NAME LIBRARY (%s)\n", argv[0], argc < 3 ? "" : dlerror());
		return 2;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
		if (strcmp(argv[1], tests[i].name) == 0) {
			tests[i].run();
			return 0;
		}
	return 2;
}
