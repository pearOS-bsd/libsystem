/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The closed libraries we wrote, called through dlsym so that the same program runs against Apple's and ours:
 *   closed_test featureflags|secinit|sanitizers|coreservices|quarantine LIBRARY
 * test/closed.sh builds ours, runs both and compares the lines.
 */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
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

/* the text forms, the accessors, and a file quarantined and read back */
static void
hex(const char *what, int r, const void *d, size_t n)
{
	printf("%s %d %zu:", what, r, n);
	for (size_t i = 0; r == 0 && i < n; i++)
		printf("%02x", ((const unsigned char *)d)[i]);
	printf("\n");
}

static void
quarantine(void)
{
	void *(*falloc)(void) = sym("_qtn_file_alloc"), *(*palloc)(void) = sym("_qtn_proc_alloc"), *(*fclone)(void *) = sym("_qtn_file_clone");
	int (*from)(void *, const void *, size_t) = sym("_qtn_file_init_with_data"), (*to)(void *, char *, size_t *) = sym("_qtn_file_to_data");
	uint32_t (*flags)(void *) = sym("_qtn_file_get_flags");
	const char *(*agent)(void *) = sym("_qtn_file_get_identifier"), *(*error)(int) = sym("_qtn_error");
	uint64_t (*when)(void *) = sym("_qtn_file_get_timestamp");
	const void *(*meta)(void *) = sym("_qtn_file_get_metadata");
	size_t (*metasize)(void *) = sym("_qtn_file_get_metadata_size");
	void (*init)(void *) = sym("_qtn_file_init"), (*settime)(void *, uint64_t) = sym("_qtn_file_set_timestamp");
	int (*setflags)(void *, uint32_t) = sym("_qtn_file_set_flags"), (*setagent)(void *, const char *) = sym("_qtn_file_set_identifier");
	int (*setmeta)(void *, const void *, size_t) = sym("_qtn_file_set_metadata");
	int (*withpath)(void *, const char *) = sym("_qtn_file_init_with_path"), (*apply)(void *, const char *) = sym("_qtn_file_apply_to_path");
	static const char *const texts[] = { "q/0081;65a1b2c3;Safari;A1B2", "q/0000;0;;", "q/0083;ffffffff;a\\x3bb c;x\\x0ay", "0081;65a1b2c3;Safari;", "q/1;2;onlyagent", "", "q/0081;1;x\\;y" };
	char out[1024], small[8], longer[400];
	size_t n;
	void *q = falloc();

	printf("names %s %s\n", (const char *)sym("_qtn_xattr_name"), (const char *)sym("_qtn_label_name"));
	for (int i = -3; i < 3; i++)
		printf("error %d %s\n", i, error(i));
	for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
		int r = from(q, texts[i], strlen(texts[i]));

		printf("data %zu %d %x %llu [%s] %zu\n", i, r, flags(q), (unsigned long long)when(q), agent(q), metasize(q));
		hex("meta", 0, meta(q), metasize(q));
		n = sizeof(out);
		r = to(q, out, &n);
		printf("back %d %zu [%s]\n", r, n, out);
		n = sizeof(small);
		r = to(q, small, &n);
		printf("short %d %zu [%s]\n", r, n, small);
	}
	init(q);
	setflags(q, 0x83);
	settime(q, 0x12345678);
	printf("set %d", setagent(q, "Pear Test;/{}$\"\\ \xc3\xa9"));
	printf(" %d %d\n", setmeta(q, "\x01\x02 z", 4), setmeta(q, out, 65));
	setmeta(q, "\x01\x02 z", 4);
	memset(longer, 'a', 300);
	longer[300] = 0;
	n = sizeof(out);
	printf("to %d", to(q, out, &n));
	printf(" %zu [%s]\n", n, out);
	void *c = fclone(q);
	printf("long %d [%s] clone [%s]\n", setagent(q, longer), agent(q), agent(c));

	char path[] = "/tmp/closed_test.XXXXXX";
	int fd = mkstemp(path);
	close(fd);
	printf("fresh %d\n", withpath(q, path));
	init(q);
	setflags(q, 0x81);
	settime(q, 0x65000000);
	setagent(q, "closed_test");
	printf("apply %d\n", apply(q, path));
	int r = withpath(q, path);
	printf("read %d %x %llu [%s]\n", r, flags(q), (unsigned long long)when(q), agent(q));
	unlink(path);
	printf("gone %d\n", withpath(q, path));

	void *p = palloc();
	int (*pfrom)(void *, const char *, size_t) = sym("_qtn_proc_init_with_data"), (*pto)(void *, char *, size_t *) = sym("_qtn_proc_to_data");
	int (*pself)(void *) = sym("_qtn_proc_init_with_self"), (*pflags)(void *, uint32_t) = sym("_qtn_proc_set_flags");
	uint32_t (*pget)(void *) = sym("_qtn_proc_get_flags");
	const char *(*pid)(void *) = sym("_qtn_proc_get_identifier"), *(*pattern)(void *) = sym("_qtn_proc_get_path_exclusion_pattern");
	static const char *const procs[] = { "q/0003;com.example.app;/tmp/\\x2a", "q/0000;x;", "q/0003;nothing", "q/ffff;x;", "bad" };

	for (size_t i = 0; i < sizeof(procs) / sizeof(procs[0]); i++) {
		int r = pfrom(p, procs[i], strlen(procs[i]));

		printf("proc %zu %d %x [%s] [%s]\n", i, r, pget(p), pid(p), pattern(p) ? pattern(p) : "-");
		n = sizeof(out);
		r = pto(p, out, &n);
		printf("back %d %zu [%s]\n", r, n, out);
	}
	printf("flags %d %d\n", pflags(p, 0x2000), pflags(p, 5));
	r = pself(p);
	printf("self %d %x [%s]\n", r, pget(p), pid(p));
}

int
main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} tests[] = { { "featureflags", featureflags }, { "secinit", secinit }, { "sanitizers", sanitizers },
	    { "coreservices", coreservices }, { "quarantine", quarantine } };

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
