/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The closed libraries we wrote, called through dlsym so that the same program runs against Apple's and ours:
 *   closed_test featureflags|secinit|sanitizers|coreservices|quarantine|sandbox LIBRARY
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

int
main(int argc, char **argv)
{
	static const struct {
		const char *name;
		void (*run)(void);
	} tests[] = { { "featureflags", featureflags }, { "secinit", secinit }, { "sanitizers", sanitizers },
	    { "coreservices", coreservices }, { "quarantine", quarantine }, { "sandbox", sandbox }, { "keymgr", keymgr }, { "trial", trial }, { "cache", cache }, };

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
