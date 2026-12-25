/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The closed libraries we wrote, called through dlsym so that the same program runs against Apple's and ours:
 *   closed_test featureflags|secinit|sanitizers|coreservices|quarantine|sandbox LIBRARY
 * test/closed.sh builds ours, runs both and compares the lines.
 */
#include <pwd.h>
#include <ftw.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <ctype.h>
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
extern size_t xpc_dictionary_get_count(xpc_object_t);
extern char *xpc_copy_description(xpc_object_t);
extern size_t xpc_array_get_count(xpc_object_t);
extern const char *xpc_array_get_string(xpc_object_t, size_t);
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

/* libsystem_sandbox: what an unsandboxed program gets back */
typedef struct { unsigned int v[8]; } token_t_;
extern unsigned int mach_task_self_;
extern int task_info(unsigned int, int, int *, unsigned int *);

#define SHOW(x)	do { errno = 0; long long r_ = (long long)(x); printf("%s = %lld %d\n", #x, r_, r_ ? errno : 0); } while (0)

static void
sandbox(void)
{
	token_t_ me;
	unsigned int count = 8;
	task_info(mach_task_self_, 15 /* TASK_AUDIT_TOKEN */, (int *)me.v, &count);

	int (*check)(int, const char *, int, ...) = sym("sandbox_check");
	int (*check_at)(token_t_, const char *, int, ...) = sym("sandbox_check_by_audit_token");
	int *no_report = sym("SANDBOX_CHECK_NO_REPORT");
	SHOW(check(getpid(), NULL, 0));
	SHOW(check(getpid(), "file-read-data", 1, "/etc/hosts"));
	SHOW(check(getpid(), "file-write-data", 1 | *no_report, "/System/Library"));
	SHOW(check(getpid(), "mach-lookup", 2, "com.apple.cfprefsd.daemon"));
	SHOW(check(getpid(), "mach-register", 3, "com.pear.x"));
	SHOW(check(getpid(), "user-preference-read", 6, "com.apple.finder"));
	SHOW(check(getpid(), "iokit-open-user-client", 0));
	SHOW(check(getpid(), "file-read-data", 99, "/etc/hosts"));
	SHOW(check(999999, "file-read-data", 1, "/etc/hosts"));
	SHOW(check_at(me, "file-read-data", 1, "/etc/hosts"));
	SHOW(((int (*)(int, unsigned long long, const char *, int, ...))sym("sandbox_check_by_uniqueid"))(getpid(), 0, "file-read-data", 1, "/etc/hosts"));

	char buf[1024] = "x";
	int (*cpath)(int, char *, size_t) = sym("sandbox_container_path_for_pid");
	SHOW(cpath(0, buf, sizeof(buf)));
	SHOW(((int (*)(token_t_, char *, size_t))sym("sandbox_container_path_for_audit_token"))(me, buf, sizeof(buf)));
	SHOW(((_Bool (*)(void))sym("_sandbox_in_a_container"))());

	char *(*issue)(const char *, const char *, unsigned) = sym("sandbox_extension_issue_file");
	long long (*consume)(const char *) = sym("sandbox_extension_consume");
	int (*release)(long long) = sym("sandbox_extension_release");
	const char **rd = sym("APP_SANDBOX_READ");
	errno = 0;
	char *t = issue(*rd, "/private/etc/hosts", 0);
	printf("issue %d %d fields\n", t != NULL, errno);
	if (t != NULL) {
		long long h = consume(t);
		printf("consume %d release %d\n", h >= 0, release(h));
	}
	printf("invalid %lld\n", consume("invalid"));
	SHOW(consume("nonsense;token"));
	char *t2 = issue(*rd, "/private/etc/hosts", 1);
	printf("flags1 %s\n", t2 ? t2 : "(null)");
	char *(*mach)(const char *, const char *, unsigned) = sym("sandbox_extension_issue_mach");
	printf("mach %d\n", mach("com.apple.app-sandbox.mach", "com.pear.x", 0) != NULL);
	int (*issue_fs)(const char *, uint64_t, char **) = sym("sandbox_issue_fs_extension");
	char *t3 = NULL;
	SHOW(issue_fs("/private/etc/hosts", 0, &t3));

	const char *names[] = { "kSBXProfileNoInternet", "kSBXProfileNoNetwork", "kSBXProfileNoWrite", "kSBXProfileNoWriteExceptTemporary", "kSBXProfilePureComputation" };
	for (int i = 0; i < 5; i++)
		printf("%s %s\n", names[i], (const char *)sym(names[i]));
	const char *strs[] = { "APP_SANDBOX_READ", "APP_SANDBOX_READ_WRITE", "APP_SANDBOX_MACH", "APP_SANDBOX_IOKIT_CLIENT", "IOS_SANDBOX_CONTAINER", "IOS_SANDBOX_APPLICATION_GROUP" };
	for (int i = 0; i < 6; i++)
		printf("%s %s\n", strs[i], *(const char **)sym(strs[i]));
	const char *words[] = { "SANDBOX_CHECK_NO_REPORT", "SANDBOX_CHECK_CANONICAL", "SANDBOX_CHECK_NOFOLLOW", "SANDBOX_CHECK_NO_APPROVAL", "SANDBOX_CHECK_ALLOW_APPROVAL",
	    "SANDBOX_CHECK_POSIX_READABLE", "SANDBOX_CHECK_POSIX_WRITEABLE", "SANDBOX_EXTENSION_DEFAULT", "SANDBOX_EXTENSION_PREFIXMATCH", "SANDBOX_EXTENSION_CANONICAL",
	    "SANDBOX_EXTENSION_NO_REPORT", "SANDBOX_EXTENSION_NO_STORAGE_CLASS", "SANDBOX_EXTENSION_NOFOLLOW", "SANDBOX_EXTENSION_NOFOLLOW_ANY", "SANDBOX_EXTENSION_USER_INTENT",
	    "SANDBOX_EXTENSION_MACL_LEARNING", "SANDBOX_PROFILE_TYPE_PLATFORM", "SANDBOX_PROFILE_TYPE_BASTION", "SANDBOX_PROFILE_TYPE_PROCESS", "SANDBOX_PROFILE_TYPE_AUTOBOX",
	    "SANDBOX_PROFILE_TYPE_GLOBAL_OVERRIDE" };
	for (int i = 0; i < 21; i++)
		printf("%s 0x%x\n", words[i], *(uint32_t *)sym(words[i]));
	const void **team = sym("kSandboxAppBundlePlatformTeamId");
	printf("team self %d\n", *team == (const void *)team);

	SHOW(((int (*)(void))sym("rootless_restricted_environment"))());
	int (*trusted)(const char *) = sym("rootless_check_trusted");
	SHOW(trusted("/System/Library"));
	SHOW(trusted("/private/tmp"));
	SHOW(((int (*)(int))sym("rootless_check_trusted_fd"))(0));
	int (*restricted)(const char *, const char *) = sym("rootless_check_restricted_flag");
	SHOW(restricted("/System/Library", NULL));
	SHOW(restricted("/private/tmp", NULL));
	SHOW(restricted("/nonexistent", NULL));
	SHOW(((int (*)(const char *, const char *))sym("rootless_check_datavault_flag"))("/private/tmp", NULL));
	SHOW(((int (*)(const char *))sym("rootless_protected_volume"))("/"));
	void *(*parse)(const char *) = sym("rootless_manifest_parse");
	_Bool (*preflight)(const char *, void *) = sym("rootless_preflight");
	void *m = parse("/System/Library/Sandbox/rootless.conf");
	const char *paths[] = { "/usr", "/usr/local/x", "/usr/bin/ls", "/private/tmp/x", "/etc/hosts", "/System", "/Applications/Safari.app", "/Library/Apple", "/nothing" };
	for (int i = 0; m != NULL && i < 9; i++)
		printf("preflight %s %d\n", paths[i], preflight(paths[i], m));
	((void (*)(void *))sym("rootless_manifest_free"))(m);
	SHOW(((int (*)(int, unsigned))sym("rootless_trusted_by_self_token"))(0, 3));

	char gpu[1024];
	SHOW(((int (*)(const char *, char *, size_t))sym("gpu_bundle_find_trusted"))("NoSuchThing", gpu, sizeof(gpu)));
	int (*pref)(const char *) = sym("sandbox_requests_integrity_protection_for_preference_domain");
	printf("pref %d %d\n", pref("com.apple.universalaccess") & 1, pref("com.apple.finder") & 1);
	SHOW(((int (*)(const char *))sym("sandbox_enable_root_translation"))("/x"));
	SHOW(((int (*)(const char *))sym("sandbox_builtin_query"))("x") & 1);
	uint64_t attrs[0x450 / 8];
	SHOW(((int (*)(void *))sym("sandbox_spawnattrs_init"))(attrs));
	SHOW(((int (*)(void *, const char *))sym("sandbox_spawnattrs_setprofilename"))(attrs, "abc"));
	SHOW(((int (*)(void *, const char *))sym("sandbox_spawnattrs_setcontainer"))(attrs, "/a/b"));
	printf("attrs %llx %llx %.16llx\n", (unsigned long long)attrs[0], (unsigned long long)attrs[1], (unsigned long long)attrs[2]);
	size_t sz = sizeof(buf);
	SHOW(((int (*)(token_t_, char *, size_t *))sym("sandbox_proc_getprofilename"))(me, buf, &sz));
	SHOW(((int (*)(const char *))sym("sandbox_note"))("pear"));
}

/* libunc exports its two version symbols and nothing else */
static void
unc(void)
{
	printf("%s", (const char *)sym("uncVersionString"));
	printf("%g\n", *(const double *)sym("uncVersionNumber"));
}

static void
keymgr(void)
{
	void *(*get)(unsigned) = sym("_keymgr_get_and_lock_processwide_ptr");
	int (*get2)(unsigned, void **) = sym("_keymgr_get_and_lock_processwide_ptr_2");
	int (*set)(unsigned, void *) = sym("_keymgr_set_and_unlock_processwide_ptr");
	int (*unlock)(unsigned) = sym("_keymgr_unlock_processwide_ptr");
	int (*mode)(unsigned, unsigned) = sym("_keymgr_set_lockmode_processwide_ptr");
	int (*getmode)(unsigned) = sym("_keymgr_get_lockmode_processwide_ptr");
	int (*count)(unsigned) = sym("_keymgr_get_lock_count_processwide_ptr");
	void *p = (void *)1;

	printf("new %d %d %d\n", unlock(901), getmode(901), count(901));
	p = get(901);
	printf("get %p count %d\n", p, count(901));
	int r = get2(901, &p);
	printf("again %d count %d\n", r, count(901));
	r = set(901, (void *)0x1234);
	printf("set %d count %d\n", r, count(901));
	p = get(901);
	printf("get %p unlock %d twice %d count %d\n", p, unlock(901), unlock(901), count(901));
	r = mode(902, 1);
	printf("mode %d %d\n", r, getmode(902));
	get(902);
	get(902);
	printf("recursive count %d\n", count(902));
	printf("unlock %d %d %d\n", unlock(902), unlock(902), unlock(902));
}

static void
trial(void)
{
	_Bool (*flag)(const char *, const char *, _Bool) = sym("_os_trial_factor_get_bool_impl");
	long (*number)(const char *, long) = sym("_os_trial_factor_get_long_impl");
	_Bool (*has)(const char *) = sym("_os_trial_factor_has_impl");
	static const char *values[] = { NULL, "", "a=1", "a/b=12 c=-3 d= e on off=", "n=99999999999999999999 m=x k=7x" };
	static const char *keys[] = { "a=", "a/b=", "c=", "d=", "e", "on", "off", "n=", "m=", "k=", "zz" };

	for (int v = 0; v < 5; v++) {
		if (values[v] != NULL)
			setenv("__TRIFactors", values[v], 1);
		for (int k = 0; k < 11; k++)
			printf("%d %s: %ld %d %d %d\n", v, keys[k], number(keys[k], 42), has(keys[k]), flag(keys[k], "off", 0), flag(keys[k], "off", 1));
	}
	printf("max %zu\n", *(size_t *)sym("MAX_FACTOR_STRING_LENGTH"));
}

static void released(void *v, void *ud) { (void)ud; printf("value released %s\n", (char *)v); }
static void key_released(void *k, void *ud) { (void)ud; printf("key released %s\n", (char *)k); }

static void
cache(void)
{
	int (*create)(const char *, const void *, void **) = sym("cache_create");
	int (*set)(void *, void *, void *, size_t) = sym("cache_set_and_retain");
	int (*get)(void *, void *, void **) = sym("cache_get_and_retain");
	int (*rel)(void *, void *) = sym("cache_release_value");
	int (*rm)(void *, void *) = sym("cache_remove");
	int (*rmall)(void *) = sym("cache_remove_all");
	int (*destroy)(void *) = sym("cache_destroy");
	void (*info)(void *, void *) = sym("cache_get_info");
	int (*with)(void *, _Bool (^)(const void *, const void *)) = sym("cache_remove_with_block");
	int (*invoke)(void *, void (*)(void *, void *, void *), void *) = sym("cache_invoke");
	void (*count_hint)(void *, unsigned) = sym("cache_set_count_hint");
	struct { uint32_t version; void *hash, *equal, *kretain, *krelease, *vrelease, *purge, *nonpurge, *ud, *vretain; } a = { 1,
	    sym("cache_key_hash_cb_cstring"), sym("cache_key_is_equal_cb_cstring"), 0, (void *)key_released, (void *)released, 0, 0, 0, 0 };
	struct { uint32_t version, keys, values, lookups, unused[2]; size_t cost; } i;
	void *c = NULL, *v;
#define INFO() do { memset(&i, 0, sizeof(i)); info(c, &i); printf("info %u %u %u %zu\n", i.version, i.keys, i.values, i.cost); } while (0)
#define GET(k) do { v = NULL; int r_ = get(c, k, &v); printf("get %s: %d %s\n", k, r_, v ? (char *)v : "-"); if (r_ == 0) rel(c, v); } while (0)
	printf("create %d %d\n", create("t", NULL, &c), create("t", &a, &c));
	printf("set %d %d %d\n", set(c, "a", "A", 1), set(c, "b", "B", 2), set(c, "b2", "B", 2));
	printf("set null %d\n", set(c, NULL, "x", 1));
	INFO();
	GET("a");
	GET("zz");
	printf("release %d\n", rel(c, "A"));
	printf("release again %d\n", rel(c, "A"));
	printf("release unknown %d\n", rel(c, "nothing"));
	printf("remove %d %d\n", rm(c, "a"), rm(c, "a"));
	printf("remove b %d\n", rm(c, "b"));
	GET("b2");
	printf("release B %d %d\n", rel(c, "B"), rel(c, "B"));
	printf("replace %d %d\n", set(c, "k", "one", 5), set(c, "k", "two", 7));
	rel(c, "one");
	rel(c, "two");
	INFO();
	__block int n = 0;
	printf("with %d\n", with(c, ^_Bool(const void *k, const void *val) { n++; return strcmp(val, "two") == 0 && k != NULL; }));
	printf("saw %d\n", n);
	INFO();
	printf("rmall %d\n", rmall(c));
	INFO();
	set(c, "x", "X", 0);
	rel(c, "X");
	printf("invoke %d\n", invoke(c, NULL, NULL));
	count_hint(c, 1);
	printf("hint %u\n", ((unsigned (*)(void *))sym("cache_get_count_hint"))(c));
	set(c, "y", "Y", 0);
	rel(c, "Y");
	INFO();
	GET("x");
	GET("y");
	printf("name %s\n", ((const char *(*)(void *))sym("cache_get_name"))(c));
	printf("destroy %d\n", destroy(c));
}

/*
 * libsystem_containermanager: the pure parts, the wire formats read by the other side (Apple's library is always loaded too, so what one writes the
 * other reads), and the calls to the running containermanagerd that only read.
 */
typedef struct { unsigned int val[8]; } token_t;

/* a value as text, dictionary keys sorted */
static void
dump(xpc_object_t o)
{
	if (o == NULL) {
		printf("-");
		return;
	}
	char *d = xpc_copy_description(o), *p, *q;
	/* the addresses differ from run to run */
	for (p = q = d; *p != '\0';)
		if (p[0] == '0' && p[1] == 'x') {
			for (p += 2; isxdigit((unsigned char)*p); p++)
				;
		} else
			*q++ = *p++;
	*q = '\0';
	/* sorted lines: a dictionary has no order */
	char *line[2048];
	int n = 0;
	for (p = strtok(d, "\n"); p != NULL && n < 2048; p = strtok(NULL, "\n"))
		line[n++] = p;
	for (int i = 1; i < n; i++)
		for (int j = i; j > 0 && strcmp(line[j - 1], line[j]) > 0; j--)
			p = line[j], line[j] = line[j - 1], line[j - 1] = p;
	for (int i = 0; i < n; i++)
		printf("%s;", line[i]);
	free(d);
}

/* libsystem_eligibility: reads only what eligibilityd keeps; the calls that would change something are given arguments the daemon refuses */
static void
eligibility(void)
{
	uint64_t (*for_name)(const char *) = sym("os_eligibility_domain_for_name");
	const char *(*note)(uint64_t) = sym("os_eligibility_get_domain_notification_name");
	int (*get)(uint64_t, uint64_t *, uint64_t *, xpc_object_t *, xpc_object_t *) = sym("os_eligibility_get_domain_answer");
	int (*all)(xpc_object_t *) = sym("os_eligibility_get_all_domain_answers");
	int (*load)(uint64_t, xpc_object_t *) = sym("load_eligibility_answers");
	xpc_object_t (*locations)(void) = sym("os_eligibility_precise_locations");
	const char *(*text)(uint32_t) = sym("os_eligibility_get_error_description");

	for (uint64_t i = 0; i < 230; i++) {
		uint64_t a = 99, s = 99;
		xpc_object_t st = NULL, cx = NULL;
		const char *n = note(i);
		int r = get(i, &a, &s, &st, &cx);
		printf("%llu %s r=%d a=%llu s=%llu ", i, n ? n : "-", r, a, s);
		dump(st);
		dump(cx);
		printf("\n");
	}
	const char *names[] = { "OS_ELIGIBILITY_DOMAIN_INVALID", "OS_ELIGIBILITY_DOMAIN_HYDROGEN", "OS_ELIGIBILITY_DOMAIN_GREYMATTER", "no" };
	for (int i = 0; i < 4; i++)
		printf("%s = %llu\n", names[i], for_name(names[i]));
	for (uint32_t i = 0; i < 18; i++)
		printf("error %u %s\n", i, text(i) ? text(i) : "(null)");
	xpc_object_t o = NULL;
	int r = all(&o);
	printf("all %d ", r);
	dump(o);
	printf("\n");
	for (uint64_t t = 0; t < 3; t++) {
		o = NULL;
		r = load(t, &o);
		printf("load %llu: %d %zu\n", t, r, o ? xpc_dictionary_get_count(o) : 0);
	}
	dump(locations());
	printf("\n");

	int (*reset)(uint64_t) = sym("os_eligibility_reset_domain");
	int (*input)(uint64_t, xpc_object_t, uint64_t) = sym("os_eligibility_set_input");
	int (*force)(uint64_t, uint64_t, xpc_object_t) = sym("os_eligibility_force_domain_answer");
	int (*force_set)(uint64_t, uint64_t, xpc_object_t) = sym("os_eligibility_force_domain_set_answers");
	int (*sysdiagnose)(const char *) = sym("os_eligibility_dump_sysdiagnose_data_to_dir");
	printf("reset %d input %d force %d set %d sysdiagnose %d\n", reset(0), input(0, NULL, 0), force(0, 0, NULL), force_set(0, 0, NULL), sysdiagnose(NULL));
	static const char *const get_names[] = { "os_eligibility_get_internal_state", "os_eligibility_get_state_dump", "os_eligibility_diff_mobile_asset" };
	for (int i = 0; i < 3; i++) {
		int (*f)(xpc_object_t *) = sym(get_names[i]);
		o = NULL;
		r = f(&o);
		printf("%s: %d %d, without a place %d\n", get_names[i], r, o != NULL, f(NULL));
	}
}

static void
containermanager_forms(void *writer, void *reader, const char *label)
{
	void *(*create)(const unsigned char *, const char *, uint64_t, uint32_t, const char *, const char *, const char *, xpc_object_t,
	    const char *, bool, bool, const char *, const char *, uint64_t *) = dlsym(writer, "container_object_create");
	void *(*set)(uint32_t, void **, uint32_t, bool, bool, bool, void *) = dlsym(writer, "container_frozenset_create");
	size_t (*out)(const void *, void *, size_t) = dlsym(writer, "container_frozenset_copyout_external_bytes");
	char *(*ser)(void *, size_t *) = dlsym(writer, "container_serialize_copy_serialized_reference");
	void *(*in)(const void *, size_t, bool) = dlsym(reader, "container_frozenset_create_from_external_bytes");
	void *(*deser)(const char *, size_t, void **) = dlsym(reader, "container_serialize_copy_deserialized_reference");
	uint32_t (*count)(const void *) = dlsym(reader, "container_frozenset_get_count");
	uint32_t (*generation)(const void *) = dlsym(reader, "container_frozenset_get_generation");
	const char *(*id)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_identifier_of_container_at_index");
	const char *(*persona)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_persona_unique_string_of_container_at_index");
	const char *(*upc)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_unique_path_component_of_container_at_index");
	const char *(*path)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_path_of_container_at_index");
	const char *(*creator)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_creator_of_container_at_index");
	uint64_t (*cls)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_container_class_of_container_at_index");
	uint32_t (*uid)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_uid_of_container_at_index");
	bool (*isnew)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_is_new_of_container_at_index");
	bool (*transient)(const void *, uint32_t) = dlsym(reader, "container_frozenset_get_is_transient_of_container_at_index");
	const char *(*oid)(void *) = dlsym(reader, "container_object_get_identifier");
	const char *(*oupc)(void *) = dlsym(reader, "container_object_get_unique_path_component");
	uint64_t (*ocls)(void *) = dlsym(reader, "container_object_get_class");
	void *objects[40], *e = NULL, *o, *s, *copy;
	unsigned char uuid[16] = { 0 };
	char name[64], upcs[64], p[96], personaname[32], creator_name[64], *r;
	static unsigned char bytes[65536];
	size_t n, length;
	uint64_t why = 0;

	for (int i = 0; i < 40; i++) {
		snprintf(name, sizeof(name), "com.example.app%d", i);
		snprintf(upcs, sizeof(upcs), "UPC-%d", i * i);
		snprintf(p, sizeof(p), "/private/var/containers/%d", i);
		uuid[0] = (unsigned char)(i + 1);
		snprintf(personaname, sizeof(personaname), "PERSONA-%d", i);
		snprintf(creator_name, sizeof(creator_name), "com.example.creator%d", i);
		objects[i] = create(uuid, name, 1 + i % 14, 501 + i % 2, p, upcs, personaname, NULL, NULL,
		    i & 1, i % 7 == 0, p + 9, creator_name, &why);
	}
	s = set(7, objects, 40, true, true, true, NULL);
	n = out(s, bytes, sizeof(bytes));
	copy = in(bytes, n, false);
	printf("%s set: %u entries, generation %u\n", label, count(copy), generation(copy));
	for (uint32_t i = 0; i < count(copy); i += 3)
		printf("  %llu %u %s %s %s %s %s %d%d\n", (unsigned long long)cls(copy, i), uid(copy, i), id(copy, i), persona(copy, i) ? persona(copy, i) : "-",
		    upc(copy, i), path(copy, i) ? path(copy, i) : "-", creator(copy, i) ? creator(copy, i) : "-", isnew(copy, i), transient(copy, i));
	for (int i = 0; i < 40; i += 13) {
		r = ser(objects[i], &length);
		printf("%s reference %zu %s\n", label, length, r);
		o = deser(r, length, &e);
		if (o) printf("  read %llu %s %s\n", (unsigned long long)ocls(o), oid(o), oupc(o));
		else printf("  not read\n");
	}
}

/* a perfect hash made by one library and read by the other: the seeds are random, so what is compared is its shape and that the indexes are unique */
static void
containermanager_phash(void *writer, void *reader, const char *label)
{
	void *(*create)(const uint64_t *, uint32_t, uint64_t) = dlsym(writer, "container_perfect_hash_create");
	size_t (*out)(const void *, void *, size_t) = dlsym(writer, "container_perfect_hash_copyout_external_bytes");
	void (*destroy)(void *) = dlsym(writer, "container_perfect_hash_destroy");
	void *(*in)(const void *, size_t, int) = dlsym(reader, "container_perfect_hash_create_from_external_bytes");
	uint32_t (*index_of)(const void *, uint64_t) = dlsym(reader, "container_perfect_hash_index_of");
	uint32_t (*count)(const void *) = dlsym(reader, "container_perfect_hash_count");
	uint32_t (*indexes)(const void *) = dlsym(reader, "container_perfect_hash_num_indexes");
	static const uint32_t sizes[] = { 2, 3, 5, 24, 25, 40, 100, 257, 1000, 5000, 60000 };
	static uint64_t keys[60000];
	static unsigned char bytes[1 << 17], seen[80000];

	printf("%s perfect hash\n", label);
	for (uint32_t i = 0; i < 60000; i++)
		keys[i] = (i + 1) * 0x9e3779b97f4a7c15ULL;
	for (uint64_t kind = 0; kind <= 5; kind++)
		for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
			uint32_t n = sizes[s], bad = 0;
			void *h = create(keys, n, kind), *r;
			size_t length;

			if (h == NULL) {
				printf("%llu %u none\n", (unsigned long long)kind, n);
				continue;
			}
			length = out(h, NULL, 0);
			out(h, bytes, sizeof(bytes));
			r = in(bytes, length, 0);
			memset(seen, 0, sizeof(seen));
			for (uint32_t i = 0; i < n; i++) {
				uint32_t x = index_of(r, keys[i]);
				if (x >= indexes(r) || seen[x]++) bad++;
			}
			printf("%llu %u: size %zu head", (unsigned long long)kind, n, length);
			for (int i = 0; i < 16; i++) printf(" %02x", bytes[i]);
			printf(" count %u indexes %u bad %u\n", count(r), indexes(r), bad);
			destroy(h);
		}
	keys[7] = keys[3];
	printf("duplicate %s\n", create(keys, 40, 0) == NULL ? "none" : "made");
}

/* the sub paths of the parts of a container, the object setters, and which function each entry of the default seams is */
static void
containermanager_parts(void)
{
	char *(*part)(uint64_t, uint64_t, const char *) = sym("container_paths_copy_part_subpath");
	void *(*create)(const unsigned char *, const char *, uint64_t, uint32_t, const char *, const char *, const char *, xpc_object_t,
	    const char *, bool, bool, const char *, const char *, uint64_t *) = sym("container_object_create");
	void (*set_uma)(void *, const char *) = sym("container_object_set_user_managed_assets_relative_path");
	void (*set_creator)(void *, const char *) = sym("container_object_set_creator_codesign_identifier");
	const char *(*uma)(void *) = sym("container_object_get_user_managed_assets_relative_path");
	const char *(*creator)(void *) = sym("container_object_get_creator_codesign_identifier");
	unsigned char uuid[16] = { 1 };
	uint64_t why = 0;

	for (uint64_t cls = 0; cls <= 16; cls++)
		for (uint64_t p = 0; p <= 7; p++)
			for (int with = 0; with < 2; with++) {
				char *s = part(cls, p, with ? "n" : NULL);
				printf("part %llu %llu %d %s\n", (unsigned long long)cls, (unsigned long long)p, with, s ? s : "(null)");
			}
	void *o = create(uuid, "org.pearos.x", 2, 501, "/tmp/x", NULL, NULL, NULL, NULL, false, false, NULL, NULL, &why);
	if (o != NULL) {
		set_uma(o, "a/b");
		set_creator(o, "org.pearos.creator");
		printf("set %s %s\n", uma(o), creator(o));
	}
	static const struct { const char *name; int count; } seams[] = { { "DISPATCH", 6 }, { "FS", 90 }, { "NOTIFY", 7 }, { "PWD", 7 }, { "QUARANTINE", 11 }, { "SANDBOX", 10 } };
	((void (*)(void))sym("container_seam_fs_ensure_lazy_loaded"))();
	for (size_t i = 0; i < sizeof(seams) / sizeof(seams[0]); i++) {
		char name[64];
		snprintf(name, sizeof(name), "CM%sSEAM_DEFAULT", seams[i].name);
		void **table = sym(name);
		for (int k = 0; k < seams[i].count; k++) {
			Dl_info info;
			printf("seam %s %d %s\n", seams[i].name, k, table[k] && dladdr(table[k], &info) && info.dli_sname ? info.dli_sname : "(null)");
		}
	}
}

/* the walk of a directory tree and the containers on the disk, in a tree of its own */
static const char *in_disk(const char *);

static void
put(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) return;
	write(fd, text, strlen(text));
	close(fd);
}

static int
remove_one(const char *path, const struct stat *st, int flag, struct FTW *at)
{
	return remove(path);
}

static void
remove_tree(const char *path)
{
	nftw(path, remove_one, 16, FTW_DEPTH | FTW_PHYS);
}

static void
write_container(const char *dir, const char *id, int cls, int n)
{
	char p[1200];
	snprintf(p, sizeof(p), "%s/.com.apple.containermanagerd.metadata.plist", dir);
	FILE *f = fopen(p, "w");
	fprintf(f, "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>MCMMetadataUUID</key><string>%08d-1111-2222-3333-444444444444</string>"
	    "<key>MCMMetadataIdentifier</key><string>%s</string><key>MCMMetadataContentClass</key><integer>%d</integer>"
	    "<key>MCMMetadataInfo</key><dict><key>k</key><string>v</string></dict></dict></plist>", n, id, cls);
	fclose(f);
}

static char disk_root[1024];
static const char *
in_disk(const char *name)
{
	static char p[1200];
	snprintf(p, sizeof(p), "%s/%s", disk_root, name);
	return p;
}

static char *fake_home(void **error) { return strdup(disk_root); }

static const char *
below(const char *p)
{
	const char *at = p ? strstr(p, "/cm_disk") : NULL;
	return at ? strchr(at + 1, '/') ? strchr(at + 1, '/') : "/" : p ? p : "(null)";
}

static char seen[64][300];
static int seen_count;

static int
by_text(const void *a, const void *b)
{
	return strcmp(a, b);
}

static void
show_container(const char *what, void *o, void *error)
{
	const char *(*id)(void *) = sym("container_object_get_identifier"), *(*path)(void *) = sym("container_object_get_path");
	uint64_t (*cls)(void *) = sym("container_object_get_class"), (*type)(void *) = sym("container_error_get_type");
	if (o) printf("%s: %s class %llu path %s\n", what, id(o), (unsigned long long)cls(o), below(path(o)));
	else printf("%s: none, error %llu\n", what, error ? (unsigned long long)type(error) : 0);
}

static void
containermanager_disk(void)
{
	char base[] = "/tmp/cm_disk.XXXXXX", p[1200];
	if (!mkdtemp(base) || !realpath(base, disk_root)) return;
	/* no shell: the test also runs in a root that has none */
	static const char *const tree[] = { "t", "t/a", "t/a/b", "t/empty", "Library", "Library/Containers", "Library/Containers/c1",
	    "Library/Containers/c1/Data", "Library/Containers/c1/Data/x", "Library/Containers/c2", "Library/Containers/bad", "Library/Containers/.hidden" };
	umask(022);
	for (size_t i = 0; i < sizeof(tree) / sizeof(tree[0]); i++) mkdir(in_disk(tree[i]), 0755);
	put(in_disk("t/a/f"), "hello");
	chmod(in_disk("t/a/f"), 0640);
	link(strdup(in_disk("t/a/f")), in_disk("t/a/hard"));
	symlink("a/f", in_disk("t/link"));
	put(in_disk("t/a/b/g"), "x");
	chmod(in_disk("t/a/b"), 0700);
	put(in_disk("Library/Containers/c1/Data/x/y"), "y");
	snprintf(p, sizeof(p), "%s/Library/Containers/c1", disk_root); write_container(p, "org.pearos.one", 2, 1);
	snprintf(p, sizeof(p), "%s/Library/Containers/c2", disk_root); write_container(p, "org.pearos.two", 4, 2);

	bool (*walk)(const char *, uint64_t, uint64_t, int *, bool (^)(void *, bool *), bool (^)(const char *)) = sym("container_traverse_directory");
	char *(*describe)(void *) = sym("container_traverse_node_copy_unlocalized_description");
	void *(*copy)(void *) = sym("container_traverse_node_copy");
	void (*node_free)(void *) = sym("container_traverse_node_free");
	const char *(*name)(void *, size_t *) = sym("container_traverse_node_get_name"), *(*path)(void *, size_t *) = sym("container_traverse_node_get_path");
	uint64_t (*get[13])(void *);
	static const char *const getters[13] = { "get_depth_from_origin", "get_optional_dp_class", "get_optional_flags", "get_optional_gid",
	    "get_optional_link_count", "get_optional_mode", "get_optional_uid", "get_subordinate_count", "get_optional_alloc_size" };
	static const char *const flags[4] = { "is_directory", "is_regular_file", "is_symlink", "optional_has_acl" };
	bool (*is[4])(void *);
	for (int i = 0; i < 9; i++) { snprintf(p, sizeof(p), "container_traverse_node_%s", getters[i]); get[i] = sym(p); }
	for (int i = 0; i < 4; i++) { snprintf(p, sizeof(p), "container_traverse_node_%s", flags[i]); is[i] = sym(p); }
	uint64_t (**gp)(void *) = get;
	bool (**ip)(void *) = is;
	snprintf(p, sizeof(p), "%s/t", disk_root);
	static const struct { uint64_t traverse, want; const char *skip, *stop; int leave_stop; } runs[] = { { 0, 0x3ff }, { 0, 0 }, { 1, 1 },
	    { 2, 0x1cf }, { 3, 2 }, { 0, 4, "a" }, { 0, 8, NULL, "f" }, { 1, 0x10, "b" }, { 0, 0x20, NULL, NULL, 1 } };
	for (size_t r = 0; r < sizeof(runs) / sizeof(runs[0]); r++) {
		int error = -1;
		const char *skip = runs[r].skip, *stop = runs[r].stop;
		int leave_stop = runs[r].leave_stop;
		uint64_t want = runs[r].want;
		printf("walk %llu %llx\n", (unsigned long long)runs[r].traverse, (unsigned long long)want);
		bool ok = walk(p, runs[r].traverse, want, &error, ^bool(void *n, bool *descend) {
			size_t pl = 0, nl = 0;
			const char *np = path(n, &pl), *nn = name(n, &nl);
			printf(" %s %zu %s %zu:", below(np), pl, nn, nl);
			for (int i = 0; i < 9; i++) {
				uint64_t v = gp[i](n);
				if (i == 0 || i == 4 || i == 5) v &= 0xffff;
				else if (i != 2 && i != 8) v &= 0xffffffff;
				printf(" %llu", (unsigned long long)v);
			}
			for (int i = 0; i < 4; i++) printf(" %d", ip[i](n));
			printf(" fd%d\n", ((int (*)(void *))sym("container_traverse_node_get_optional_parent_fd"))(n) >= 0);
			void *c = copy(n);
			char *d = describe(c);
			printf("  %zu\n", d ? strcspn(d, "[") : 0);
			free(d);
			node_free(c);
			if (skip && strcmp(nn, skip) == 0) *descend = false;
			return !(stop && strcmp(nn, stop) == 0);
		}, ^bool(const char *dir) { printf(" leave %s\n", below(dir)); return !leave_stop; });
		printf(" = %d %d\n", ok, error);
	}
	/* deeper than the walk keeps buffers: the outer directories are read again */
	snprintf(p, sizeof(p), "%s/deep", disk_root);
	mkdir(p, 0755);
	for (int i = 0; i < 22; i++) {
		size_t n = strlen(p);
		strcpy(p + n, "/d"); mkdir(p, 0755);
		strcpy(p + n, "/a"); put(p, "");
		strcpy(p + n, "/z"); put(p, "");
		strcpy(p + n, "/d");
	}
	snprintf(p, sizeof(p), "%s/deep", disk_root);
	{
		__block int nodes = 0, deepest = 0;
		__block unsigned long sum = 0;
		int error = -1;
		bool ok = walk(p, 0, 0, &error, ^bool(void *n, bool *d) {
			nodes++;
			int at = (int)(gp[0](n) & 0xff);
			if (at > deepest) deepest = at;
			for (const char *c = path(n, NULL); *c; c++) sum = sum * 31 + (unsigned char)(strstr(path(n, NULL), "/deep") ? *c : 0);
			return true;
		}, NULL);
		printf("deep %d nodes %d depth %d\n", ok, nodes, deepest);
	}
	/* the helpers of the walk */
	{
		void (*init)(void *) = sym("_container_traverse_state_init"), (*deinit)(void *) = sym("_container_traverse_state_deinit");
		bool (*add)(void *, const char *, size_t) = sym("_container_traverse_path_push");
		void (*cut)(void *) = sym("_container_traverse_path_pop");
		const char *(*last)(const char *, size_t, size_t *) = sym("_container_traverse_get_last_path_component");
		void *(*make)(void *) = sym("_container_traverse_continuation_create"), *(*take)(void *) = sym("_container_traverse_continuation_pop");
		void (*give)(void *, void *) = sym("_container_traverse_continuation_push"), (*drop)(void *, void *) = sym("_container_traverse_continuation_free");
		unsigned char state[0x420];
		init(state);
		char big[1100];
		memset(big, 'n', sizeof(big));
		static const size_t sizes[] = { 3, 1, 1020, 5 };
		for (int i = 0; i < 4; i++) {
			int added = add(state, big, sizes[i]);
			printf("push %zu %d length %u\n", sizes[i], added, *(uint16_t *)(state + 0x418));
		}
		for (int i = 0; i < 4; i++) {
			cut(state);
			printf("pop length %u %zu\n", *(uint16_t *)(state + 0x418), strlen((char *)state + 0x18));
		}
		const char *words[] = { "/a/bc", "abc", "a/", "/" };
		for (int i = 0; i < 4; i++) {
			size_t n = 99;
			const char *r = last(words[i], strlen(words[i]), &n);
			printf("last %s: %s %zu\n", words[i], r ? r : "(null)", n);
		}
		for (int i = 0; i < 18; i++) printf("%d", make(state) != NULL);
		printf(" depth %u buffers %u\n", state[0x41b], state[0x41a]);
		void *one = take(state);
		printf("taken %d depth %u\n", one != NULL, state[0x41b]);
		give(state, one);
		one = take(state);
		drop(state, one);
		printf("freed depth %u\n", state[0x41b]);
		deinit(state);
		printf("empty %d\n", take(state) == NULL);
	}
	int error = -1;
	printf("missing %d", walk("/tmp/cm_disk.none", 0, 0, &error, ^bool(void *n, bool *d) { return true; }, NULL));
	printf(" %d\n", error);
	error = -1;
	printf("no path %d %d\n", walk(NULL, 0, 0, &error, ^bool(void *n, bool *d) { return true; }, NULL), error);
	snprintf(p, sizeof(p), "%s/t/a/f", disk_root);
	error = -1;
	printf("file %d", walk(p, 0, 0, &error, ^bool(void *n, bool *d) { printf(" %s", below(((const char *(*)(void *, size_t *))path)(n, NULL))); return true; }, NULL));
	printf(" %d\n", error);
	char *d = describe(NULL);
	printf("description %s, getters %u %d\n", d, (unsigned)get[0](NULL), is[0](NULL));

	/* containers on the disk */
	void *(*at)(int, bool, bool, void **) = sym("container_paths_copy_container_at");
	void *(*from)(const char *, char **, void **) = sym("container_paths_copy_container_from_path");
	bool (*enumerate)(int, void *, void *, bool (^)(void *, void *)) = sym("container_paths_enumerate_containers_at");
	void (*object_free)(void *) = sym("container_object_free"), (*error_free)(void *) = sym("container_error_free");
	xpc_object_t (*info)(void *) = sym("container_object_get_info");
	static const char *const dirs[] = { "Library/Containers/c1", "Library/Containers/c2", "Library/Containers/bad", "t" };
	for (int i = 0; i < 4; i++)
		for (int with = 0; with < 2; with++) {
			void *e = NULL;
			snprintf(p, sizeof(p), "%s/%s", disk_root, dirs[i]);
			int fd = open(p, O_RDONLY);
			void *o = at(fd, with, false, &e);
			show_container(dirs[i], o, e);
			if (o) printf(" info %d\n", info(o) != NULL);
			if (o) object_free(o);
			if (e) error_free(e);
			close(fd);
		}
	/* the seam: our home is the tree */
	void **table = sym("CMCONTAINERSEAM_DEFAULT");
	struct { void *f[4]; } seam = { { table[0], table[1], (void *)fake_home, table[3] } };
	for (int k = 0; k < 4; k++) {
		Dl_info where;
		printf("seam CONTAINER %d %s\n", k, dladdr(table[k], &where) && where.dli_sname ? where.dli_sname : "(null)");
	}
	((void (*)(typeof(seam)))sym("container_seam_container_set_common"))(seam);
	static const char *const paths[] = { "Library/Containers/c1", "Library/Containers/c1/Data", "Library/Containers/c1/Data/x/y",
	    "Library/Containers/c1/Datax", "Library/Containers/c2/q", "Library/Containers/bad", "Library/Containers", "Library/Caches", "t/a/f" };
	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		void *e = NULL;
		char *rest = NULL;
		snprintf(p, sizeof(p), "%s/%s", disk_root, paths[i]);
		void *o = from(p, &rest, &e);
		show_container(paths[i], o, e);
		printf(" rest %s\n", rest ? rest : "(null)");
		if (o) object_free(o);
		if (e) error_free(e);
	}
	const char *others[] = { NULL, "/private/var/containers/none", "/usr/lib" };
	for (int i = 0; i < 3; i++) {
		void *e = NULL;
		void *o = from(others[i], NULL, &e);
		show_container(others[i] ? others[i] : "(null)", o, e);
		if (e) error_free(e);
	}
	((void (*)(void))sym("container_seam_container_reset"))();

	void *(*context)(void) = sym("container_paths_context_create");
	void (*set_class)(void *, uint64_t) = sym("container_paths_context_set_class"), (*set_flags)(void *, uint64_t) = sym("container_paths_context_set_flags");
	void (*set_persona)(void *, const char *) = sym("container_paths_context_set_persona_unique_string");
	void (*context_free)(void *) = sym("container_paths_context_free");
	int home_fd = open(disk_root, O_RDONLY);
	for (uint64_t cls = 0; cls <= 15; cls++) {
		void *c = context();
		set_class(c, cls);
		set_flags(c, 1);
		__block int found = 0, failed = 0;
		bool ok = enumerate(home_fd, NULL, c, ^bool(void *o, void *e) {
			if (o) {
				found++;
				snprintf(seen[seen_count++ % 64], 300, "%s %s", ((const char *(*)(void *))sym("container_object_get_identifier"))(o),
				    below(((const char *(*)(void *))sym("container_object_get_path"))(o)));
			} else failed++;
			return true;
		});
		qsort(seen, seen_count, sizeof(seen[0]), by_text);
		for (int i = 0; i < seen_count; i++) printf(" item %s\n", seen[i]);
		seen_count = 0;
		printf("enumerate %llu = %d found %d failed %d\n", (unsigned long long)cls, ok, found, failed);
		context_free(c);
	}
	printf("enumerate no context %d\n", enumerate(home_fd, NULL, NULL, ^bool(void *o, void *e) { printf(" told %d %d\n", o != NULL, e != NULL); return true; }));
	close(home_fd);

	char *(*root)(const char *, uint64_t, void *) = sym("container_paths_copy_container_root_path_for_context");
	for (uint64_t cls = 0; cls <= 15; cls++)
		for (uint64_t type = 0; type < 5; type++)
			for (int k = 0; k < 4; k++) {
				void *c = context();
				set_class(c, cls);
				if (k & 1) set_persona(c, "com.apple.containermanager.current-persona");
				char *s = root(k & 2 ? "/pre" : NULL, type, c);
				printf("root %llu %llu %d %s\n", (unsigned long long)cls, (unsigned long long)type, k, s ? (strstr(s, "/Users/") ? "home" : s) : "(null)");
				context_free(c);
			}
	printf("root no context %d\n", root("/pre", 0, NULL) != NULL);

	char *(*home_part)(uid_t, uint64_t, void **) = sym("container_paths_copy_uid_home_relative");
	bool (*make)(uid_t, uint64_t, char **, void **) = sym("container_paths_create_uid_home_relative");
	for (uint64_t type = 1; type <= 3; type++) {
		void *e = NULL;
		char *a = home_part(getuid(), type, &e);
		printf("home %llu %s error %d\n", (unsigned long long)type, a ? "path" : "(null)", e != NULL);
	}
	/* what stops the process does so in a child */
	for (int k = 1; k <= 4; k++) {
		pid_t child = fork();
		if (child == 0) {
			char *made = NULL;
			void *e = NULL;
			if (k <= 3) {
				bool ok = make(getuid(), k, &made, &e);
				printf("make %d %d %s\n", k, ok, made && strstr(made, "/Library") ? strstr(made, "/Library") : "(null)");
			} else
				((void (*)(const char *, uid_t))sym("container_log_replication_enable_to_uid_relative_path"))("pearos-test", getuid());
			_exit(0);
		}
		int status = 0;
		waitpid(child, &status, 0);
		printf("child %d stopped %d\n", k, WIFSIGNALED(status) != 0);
	}
	((void (*)(void))sym("container_log_replication_disable"))();
	((void (*)(uid_t))sym("container_log_replication_prune_for_uid"))(getuid());
	remove_tree(disk_root);
}

static void
containermanager(void)
{
	void *apple = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL | RTLD_FIRST);
	uint64_t (*normalized)(uint64_t) = sym("container_class_normalized");
	bool (*subdir)(uint64_t) = sym("container_class_supports_data_subdirectory");
	bool (*randomized)(uint32_t, uint64_t, bool) = sym("container_class_supports_randomized_path");
	xpc_object_t (*subdirectories)(uint64_t, uint64_t *) = sym("container_subdirectories_for_class");
	char *(*name)(uint64_t, uint64_t, uint32_t) = sym("_container_notify_copy_notify_name");
	const char *(*description)(uint64_t) = sym("container_get_error_description");
	void *(*error)(uint64_t, uint64_t, const char *, int, const char *) = sym("container_error_create_with_message");
	char *(*text)(void *) = sym("container_error_copy_unlocalized_description");
	char *(*encode)(const void *, size_t) = sym("container_base64_encode");
	char *(*decode)(const char *) = sym("container_base64_decode_string");
	void (*component)(char *, const char *, size_t) = sym("container_fs_add_path_component");
	const char **classes = sym("CONTAINER_CLASS_NAMES");
	const uint32_t *system_uid = sym("CONTAINER_SYSTEM_UID"), *install = sym("CONTAINER_INSTALLATION_UID");
	void *(*query)(void) = sym("container_query_create");
	void (*query_class)(void *, uint64_t) = sym("container_query_set_class");
	void (*query_identifiers)(void *, xpc_object_t) = sym("container_query_set_identifiers");
	void (*query_flags)(void *, uint64_t) = sym("container_query_operation_set_flags");
	long long (*query_count)(void *) = sym("container_query_count_results");
	void *(*single)(void *) = sym("container_query_get_single_result");
	bool (*iterate)(void *, bool (^)(void *)) = sym("container_query_iterate_results_sync");
	void *(*last)(void *) = sym("container_query_get_last_error");
	uint64_t (*type)(void *) = sym("container_error_get_type");
	const char *(*oid)(void *) = sym("container_object_get_identifier");
	const char *(*opath)(void *) = sym("container_object_get_path");
	void (*query_free)(void *) = sym("container_query_free");
	char *(*group)(const char *, uint64_t *) = sym("container_create_or_lookup_app_group_path_by_app_group_identifier");
	char *(*lookup)(uint64_t, const char *, bool, bool, bool *, uint64_t *) = sym("container_create_or_lookup_path_for_current_user");
	void *(*lookup_object)(uint64_t, const char *, bool, bool, bool *, uint64_t *) = sym("container_create_or_lookup_for_current_user");
	xpc_object_t (*personas)(uint64_t *) = sym("container_copy_persona_unique_strings");
	uint64_t (*usage)(void *, uint64_t *) = sym("container_disk_usage");
	xpc_object_t (*info)(void *, uint64_t *) = sym("container_copy_info");
	const char *bytes = "containermanager\x01\x02\xff", *home = getenv("HOME");
	char path[64], *s;

	for (uint64_t c = 0; c < 16; c++) {
		uint64_t why = 0;
		xpc_object_t a = subdirectories(c, &why);

		printf("class %llu %s: %llu %d %d%d%d%d %llu", (unsigned long long)c, classes[c] ? classes[c] : "-", (unsigned long long)normalized(c),
		    subdir(c), randomized(1, c, false), randomized(2, c, false), randomized(6, c, false), randomized(1, c, true),
		    (unsigned long long)why);
		if (a) for (size_t i = 0; i < xpc_array_get_count(a); i++) printf(" %s", xpc_array_get_string(a, i));
		printf("\n");
		for (uint64_t e = 0; e < 4 && c > 0 && c < 15; e++) printf("  %s", name(c, e, 501));
		printf("\n");
	}
	printf("uids %u %u\n", *system_uid, *install);
	for (uint64_t t = 0; t < 171; t++) printf("%s ", description(t));
	printf("\n%s\n", text(error(3, 38, NULL, 0, NULL)));
	printf("%s\n", text(error(2, 21, "/tmp/x", 2, "words")));
	printf("%s\n", text(error(1, 72, NULL, 0, "only a message")));
	for (size_t n = 1; n < 8; n++) { s = encode(bytes, n); printf("%s=%zu ", s, strlen(decode(s))); }
	printf("\n");
	strcpy(path, "/a"); component(path, "/b", sizeof(path)); component(path, "c/", sizeof(path)); printf("%s\n", path);
	containermanager_forms(lib, apple, "written by it, read by Apple:");
	containermanager_forms(apple, lib, "written by Apple, read by it:");
	containermanager_phash(lib, apple, "written by it, read by Apple:");
	containermanager_phash(apple, lib, "written by Apple, read by it:");
	containermanager_parts();
	containermanager_disk();

	/* the daemon */
	for (uint64_t c = 0; c < 16; c++) {
		void *q = query(), *o;
		long long n;

		if (c >= 1 && c <= 14) query_class(q, c);
		query_flags(q, 0x900000000ull);
		n = query_count(q);
		printf("query %llu: %lld results, error %llu\n", (unsigned long long)c, n, (unsigned long long)type(last(q)));
		if (n > 0) {
			__block int shown = 0;

			iterate(q, ^bool(void *r) {
				printf("  %s %s\n", oid(r), opath(r) ? "has a path" : "no path");
				return ++shown < 3;
			});
			o = single(q);
			printf("  single %s %llu\n", o ? "yes" : "no", (unsigned long long)type(last(q)));
		}
		query_free(q);
	}
	{
		uint64_t why = 0;
		bool existed = false;
		void *o;

		s = group("group.com.apple.notes", &why);
		printf("app group %s %llu\n", s && home ? strstr(s, "Library/") : "-", (unsigned long long)why);
		s = group(NULL, &why);
		printf("no app group %p %llu\n", (void *)s, (unsigned long long)why);
		s = lookup(2, "org.pearos.cmtest", true, false, &existed, &why);
		why = 0;
		s = lookup(2, "org.pearos.cmtest", true, false, &existed, &why);
		printf("data container %s existed %d %llu\n", s ? s + strlen(home) : "-", existed, (unsigned long long)why);
		s = lookup(2, "org.pearos.cmtest.none", false, false, &existed, &why);
		printf("missing container %s %llu\n", s ? s : "-", (unsigned long long)why);
		why = 0;
		o = lookup_object(2, "org.pearos.cmtest", false, false, &existed, &why);
		printf("object %s %llu\n", o ? oid(o) : "-", (unsigned long long)why);
		if (o) {
			xpc_object_t d = info(o, &why);

			printf("info %d %llu, usage %d %llu\n", d != NULL, (unsigned long long)why, usage(o, &why) > 0, (unsigned long long)why);
		}
		why = 0;
		personas(&why);
		printf("personas %llu\n", (unsigned long long)why);
	}
}

/* libsystem_darwindirectory: reads the Mac's own record store; it changes nothing */
static void
darwindirectory(void)
{
	struct rec { uint8_t type; uint32_t id; const char *name; unsigned char uuid[16]; uint8_t is_mutable; uint16_t generation;
	    union { struct { uint32_t gid; const char *full, *home, *shell; } user; const char **members; } u; };
	struct filter { int type; union { uint32_t id; const char *name; unsigned char uuid[16]; } v __attribute__((aligned(8))); };
	typedef void (^block_t)(const struct rec *, bool *);
	bool (*apply)(int, block_t) = sym("DarwinDirectoryRecordStoreApply");
	bool (*apply_filter)(int, const struct filter *, block_t) = sym("DarwinDirectoryRecordStoreApplyWithFilter");
	uint16_t (*generation)(void) = sym("DarwinDirectoryGetGeneration");

	printf("generation %u\n", generation());
	__block int n = 0;
	block_t show = ^(const struct rec *r, bool *stop) {
		(void)stop;
		n++;
		printf("%u %u %s %u %u ", r->type, r->id, r->name, r->is_mutable, r->generation);
		for (int i = 0; i < 16; i++) printf("%02x", r->uuid[i]);
		if (r->type == 0)
			printf(" %u|%s|%s|%s\n", r->u.user.gid, r->u.user.full, r->u.user.home, r->u.user.shell);
		else {
			for (const char **m = r->u.members; *m; m++) printf(" %s", *m);
			printf("\n");
		}
	};
	for (int type = 0; type < 2; type++) {
		n = 0;
		apply(type, show);
		printf("%d records\n", n);
		__block int seen = 0;
		apply(type, ^(const struct rec *r, bool *stop) { printf("first %s\n", r->name); *stop = ++seen == 3; });
		__block struct filter f = { 1, { 0 } };
		for (const char *const *name = (const char *const []){ "root", "daemon", "nobody", "wheel", "admin", "_www",
		    "no such name", "roo", "rootx", "", NULL }; *name; name++) {
			f.type = 1;
			f.v.name = *name;
			printf("name %s:\n", *name);
			apply_filter(type, &f, show);
		}
		for (const uint32_t *id = (const uint32_t []){ 0, 1, 70, 80, 4294967294u, 4294967295u, 123456 }, *e = id + 7;
		    id < e; id++) {
			memset(&f, 0, sizeof(f));
			f.v.id = *id;
			printf("id %u:\n", *id);
			apply_filter(type, &f, show);
		}
		/* every record again by its UUID; then a UUID nothing has */
		__block int found = 0, total = 0;
		__block unsigned char (*uuids)[16] = calloc(1024, 16);
		apply(type, ^(const struct rec *r, bool *stop) { (void)stop; if (total < 1024) memcpy(uuids[total++], r->uuid, 16); });
		for (int i = 0; i < total; i++) {
			f.type = 2;
			memcpy(f.v.uuid, uuids[i], 16);
			apply_filter(type, &f, ^(const struct rec *r, bool *stop) { (void)stop; found += !memcmp(r->uuid, uuids[i], 16); });
		}
		printf("by uuid %d of %d\n", found, total);
		memset(f.v.uuid, 0x5a, 16);
		apply_filter(type, &f, show);
		free(uuids);
	}
	printf("generation %u\n", generation());
}

int
main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} tests[] = { { "featureflags", featureflags }, { "secinit", secinit }, { "sanitizers", sanitizers },
	    { "coreservices", coreservices }, { "quarantine", quarantine }, { "sandbox", sandbox }, { "keymgr", keymgr }, { "trial", trial }, { "cache", cache }, { "containermanager", containermanager }, { "eligibility", eligibility },
	    { "darwindirectory", darwindirectory }, { "unc", unc }, };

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
