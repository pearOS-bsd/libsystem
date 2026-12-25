/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_secinit: written from the behaviour of the library of macOS 26.7.2 (x86_64, decompiled; wire in
 * pearOS-bsd/docs development/SECINITD.md).  libSystem's initializer calls _libsecinit_initializer: a program
 * with com.apple.security.app-sandbox asks com.apple.secinitd for its container and sandbox profile and enters
 * it.  The other exports are the privileged file operations (com.apple.secinitd.fileoperations).
 */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <libgen.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mach-o/loader.h>

#include "pear_closed.h"

extern char **environ;

static xpc_object_t entitlements;
static xpc_object_t secinitd_reply;
static bool app_sandbox;

static void die(const char *what) __attribute__((noreturn));
static void
die(const char *what)
{
	fprintf(stderr, "libsecinit: %s\n", what);
	abort();
}

/* Unity players that move their data folder are left alone by Apple: the initializer stops the process. */
static void
check_unity_player(void)
{
	static const char *const args[] = { "-datafolder", "--datafolder", "-overridemonosearchpath",
	    "--overridemonosearchpath", "-xrsdk-pre-init-library", "--xrsdk-pre-init-library" };
	const struct mach_header_64 *mh = (const void *)_dyld_get_image_header(0);
	const struct load_command *lc = (const void *)(mh + 1);
	bool unity = false;

	for (uint32_t i = 0; i < mh->ncmds && !unity; i++) {
		if (lc->cmd == LC_LOAD_DYLIB) {
			const struct dylib_command *dc = (const void *)lc;
			char *b = basename((char *)lc + dc->dylib.name.offset);
			unity = b != NULL && strcmp(b, "UnityPlayer.dylib") == 0;
		}
		lc = (const void *)((const char *)lc + lc->cmdsize);
	}
	if (!unity || _NSGetArgc() == NULL || _NSGetArgv() == NULL)
		return;
	for (int i = 0; i < *_NSGetArgc(); i++)
		for (size_t j = 0; j < sizeof(args) / sizeof(args[0]); j++)
			if (strcasecmp((*_NSGetArgv())[i], args[j]) == 0)
				die("malformed argv");
}

static bool
previewable(void)
{
	if (entitlements == NULL || !xpc_dictionary_get_bool(entitlements, "com.apple.security.get-task-allow"))
		return false;
	return dlsym(RTLD_MAIN_ONLY, "__previews_blank_executor_main") != NULL ||
	    dlsym(RTLD_MAIN_ONLY, "__debug_blank_executor_main") != NULL;
}

static xpc_object_t
registration_request(void)
{
	static const char *const dyld_vars[] = { "DYLD_FRAMEWORK_PATH", "DYLD_LIBRARY_PATH",
	    "DYLD_INSERT_LIBRARIES", "DYLD_IMAGE_SUFFIX" };
	xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);

	xpc_dictionary_set_uint64(msg, "SECINITD_MESSAGE_TYPE_KEY", 1);
	xpc_dictionary_set_uint64(msg, "SECINITD_REGISTRATION_MESSAGE_VERSION_NUMBER_KEY", 1);

	xpc_object_t paths = xpc_array_create(NULL, 0);
	uint32_t size = 0;
	char *exe = NULL;
	_NSGetExecutablePath(NULL, &size);
	if (size != 0 && (exe = malloc(size)) != NULL && _NSGetExecutablePath(exe, &size) == 0)
		xpc_array_set_string(paths, (size_t)-1, exe);
	free(exe);
	for (uint32_t i = 0, n = _dyld_image_count(); i < n; i++) {
		const char *name = _dyld_get_image_name(i);
		if (name != NULL)
			xpc_array_set_string(paths, (size_t)-1, name);
	}
	xpc_dictionary_set_value(msg, "SECINITD_REGISTRATION_MESSAGE_IMAGE_PATHS_ARRAY_KEY", paths);
	xpc_release(paths);

	xpc_object_t vars = xpc_dictionary_create(NULL, NULL, 0);
	for (size_t i = 0; i < 4; i++) {
		const char *v = getenv(dyld_vars[i]);
		if (v != NULL && *v != '\0')
			xpc_dictionary_set_string(vars, dyld_vars[i], v);
	}
	xpc_dictionary_set_value(msg, "SECINITD_REGISTRATION_MESSAGE_DYLD_VARIABLES_KEY", vars);
	xpc_release(vars);

	xpc_dictionary_set_string(msg, "SECINITD_REGISTRATION_MESSAGE_SHORT_NAME_KEY", *_NSGetProgname());
	xpc_dictionary_set_bool(msg, "SECINITD_REGISTRATION_MESSAGE_IS_PREVIEWABLE", previewable());
	if (os_variant_allows_internal_security_policies("com.apple.secinit")) {
		const char *home = getenv("CFFIXED_USER_HOME");
		if (home != NULL && *home != '\0')
			xpc_dictionary_set_string(msg, "SECINITD_REGISTRATION_MESSAGE_CFFIXED_USER_HOME", home);
	}
	return msg;
}

static bool
dir_is_empty(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *e;
	bool empty = true;

	if (d == NULL)
		return false;
	while (empty && (e = readdir(d)) != NULL)
		empty = strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0;
	closedir(d);
	return empty;
}

static bool
path_is_mountpoint(const char *path)
{
	struct stat st, parent;
	char buf[MAXPATHLEN];

	if (stat(path, &st) != 0 || dirname_r(path, buf) == NULL || stat(buf, &parent) != 0)
		return false;
	return st.st_dev != parent.st_dev || st.st_ino == parent.st_ino;
}

/* secinitd answered with a failure: exit quietly when the home directory is not there, crash otherwise. */
static void __attribute__((noreturn))
registration_failed(xpc_object_t reply)
{
	const char *reason = xpc_dictionary_get_string(reply, "SECINITD_REPLY_MESSAGE_FAILURE_REASON");
	const char *signature = xpc_dictionary_get_string(reply, "SECINITD_REPLY_MESSAGE_FAILURE_SIGNATURE");
	const char *domain = xpc_dictionary_get_string(reply, "SECINITD_FAILURE_ERROR_DOMAIN");
	int64_t code = xpc_dictionary_get_int64(reply, "SECINITD_FAILURE_ERROR_CODE");
	char *tmp = NULL;

	if ((reason == NULL || *reason == '\0') && domain != NULL && code != 0 &&
	    asprintf(&tmp, "%s:%lld", domain, (long long)code) >= 0)
		reason = tmp;
	if (reason == NULL || *reason == '\0')
		reason = "<no details for error>";
	if (signature == NULL || *signature == '\0')
		signature = reason;

	if (domain != NULL) {
		/* weak: a root without libsystem_containermanager must still load this library */
		extern bool container_error_is_fatal(int, uint64_t) __attribute__((weak_import));
		if (strcmp(domain, "MCMErrorDomain") == 0 && container_error_is_fatal && !container_error_is_fatal(1, (uint64_t)code)) {
			fprintf(stderr, "libsecinit: %s\n", signature);
			_exit(1);
		}
		if (strcmp(domain, "com.apple.sandbox.container") == 0 && code == 0x4b59000c) {
			fprintf(stderr, "libsecinit: %s\n", signature);
			_exit(1);
		}
	}
	struct passwd *pw = getpwuid(geteuid());
	if (pw != NULL && ((access(pw->pw_dir, F_OK) != 0 && errno == ENOENT) ||
	    (dir_is_empty(pw->pw_dir) && !path_is_mountpoint(pw->pw_dir)))) {
		fprintf(stderr, "libsecinit: Home directory %s does not exist or is otherwise temporarily unavailable\n",
		    pw->pw_dir);
		_exit(1);
	}
	die(reason);
}

static void
enter_sandbox(void)
{
	xpc_object_t msg = registration_request(), reply = NULL;
	uint64_t flags = geteuid() == 0 ? 6 : 4;
	int err = 0;

	for (int try = 1; try <= 5 && reply == NULL; try++) {
		xpc_pipe_t pipe = xpc_pipe_create("com.apple.secinitd", flags);
		if (pipe == NULL)
			abort_with_reason(OS_REASON_LIBSYSTEM, 3,
			    "Failed to look up com.apple.secinitd. Session shutting down?", 1);
		err = xpc_pipe_routine(pipe, msg, &reply);
		if (err != 0)
			usleep(try * 1000);
		xpc_release(pipe);
	}
	if (reply == NULL) {
		char buf[128];
		snprintf(buf, sizeof(buf), "No secinitd response: %d - %s", err, strerror(err));
		die(buf);
	}
	if (xpc_get_type(reply) != &_xpc_type_dictionary)
		die("Bogus reply message.");
	if (xpc_dictionary_get_uint64(reply, "SECINITD_MESSAGE_TYPE_KEY") != 2)
		registration_failed(reply);
	secinitd_reply = reply;
	xpc_release(msg);

	xpc_object_t profile = xpc_dictionary_get_value(reply, "SECINITD_REPLY_MESSAGE_SANDBOX_PROFILE_DATA_KEY");
	if (profile == NULL)
		return;
	if (xpc_get_type(profile) != &_xpc_type_data)
		die("Reply message: invalid sandbox profile data.");
	if (xpc_dictionary_get_int64(reply, "SECINITD_REPLY_MESSAGE_VERSION_NUMBER_KEY") < 2)
		return;

	const char *root = xpc_dictionary_get_string(reply, "SECINITD_REPLY_MESSAGE_CONTAINER_ROOT_PATH_KEY");
	const char *id = xpc_dictionary_get_string(reply, "SECINITD_REPLY_MESSAGE_CONTAINER_ID_KEY");
	const char *ext = xpc_dictionary_get_string(reply, "SECINITD_REPLY_MESSAGE_CONTAINER_ROOT_EXTENSION_KEY");
	xpc_object_t tokens = xpc_dictionary_get_array(reply, "SECINITD_REPLY_MESSAGE_TOKENS_KEY");
	if (root == NULL || *root == '\0' || root[strlen(root) - 1] == '/')
		die("Reply message: invalid container root path.");
	if (id == NULL || *id == '\0')
		die("Reply message: invalid container ID string.");
	if (ext == NULL || *ext == '\0')
		die("Reply message: invalid container extension.");

	if (xpc_dictionary_get_bool(reply, "SECINITD_REPLY_MESSAGE_REQUIRES_MIGRATION_KEY")) {
		xpc_object_t empty = xpc_dictionary_create_empty(), answer = NULL;
		xpc_pipe_t pipe = xpc_pipe_create("com.apple.ContainerMigrationService", flags);
		if (pipe == NULL)
			abort_with_reason(OS_REASON_LIBSYSTEM, 3,
			    "Failed to look up com.apple.ContainerMigrationService. Session shutting down?", 1);
		err = xpc_pipe_routine(pipe, empty, &answer);
		xpc_release(pipe);
		xpc_release(empty);
		if (answer == NULL) {
			char buf[128];
			snprintf(buf, sizeof(buf), "No ContainerMigrationService response: %d - %s", err, strerror(err));
			die(buf);
		}
		xpc_release(answer);
	}

	struct {
		const void *profile;
		size_t length;
		const char *container;
		size_t container_length;
	} set = { xpc_data_get_bytes_ptr(profile), xpc_data_get_length(profile), root, strlen(root) + 1 };
	if (__sandbox_ms("Sandbox", 0, &set) != 0)
		die("Could not set sandbox profile data (SYSCALL_SET_USERLAND_PROFILE)");
	_xpc_runtime_process_has_entered_sandbox();
	if (sandbox_extension_consume(ext) < 0)
		die("Failed to consume container extension (sandbox_extension_consume)");
	if (tokens != NULL && xpc_array_get_count(tokens) != 0)
		xpc_array_apply(tokens, ^bool(size_t i, xpc_object_t t) {
			const char *s = xpc_string_get_string_ptr(t);
			if (s != NULL)
				sandbox_extension_consume(s);
			return true;
		});

	if (app_sandbox)
		chdir(root);
	setenv("HOME", root, 1);
	setenv("CFFIXED_USER_HOME", root, 1);
	setenv("APP_SANDBOX_CONTAINER_ID", id, 1);

	uint64_t qtn = xpc_dictionary_get_uint64(reply, "SECINITD_REPLY_MESSAGE_QTN_PROC_FLAGS_KEY");
	if (qtn != 0) {
		struct {
			uint64_t zero0;
			const char *progname;
			uint64_t zero1[6];
			uint64_t flags;
		} q = { 0, *_NSGetProgname(), { 0 }, qtn };
		__sandbox_ms("Quarantine", 0x57, &q);
	}

	char tmpdir[MAXPATHLEN];
	strlcpy(tmpdir, root, sizeof(tmpdir));
	strlcat(tmpdir, "/tmp/", sizeof(tmpdir));
	setenv("TMPDIR", tmpdir, 1);
}

void
_libsecinit_initializer(void)
{
	check_unity_player();
	entitlements = xpc_copy_entitlements_for_self();
	if (entitlements != NULL && xpc_dictionary_get_bool(entitlements, "com.apple.security.app-sandbox")) {
		app_sandbox = true;
		enter_sandbox();
	}
	if (entitlements != NULL) {
		xpc_release(entitlements);
		entitlements = NULL;
	}
	if (secinitd_reply != NULL) {
		xpc_release(secinitd_reply);
		secinitd_reply = NULL;
	}
}

void
libsecinit_delete_all_data_container_content_for_current_user(void)
{
	extern void container_delete_all_data_container_content_for_current_user(void) __attribute__((weak_import));
	if (container_delete_all_data_container_content_for_current_user)
		container_delete_all_data_container_content_for_current_user();
}

/* auth is an AuthorizationExternalForm (32 bytes).  Returns an errno for a local failure, else secinitd's OSStatus. */
static int32_t
fileop(uint64_t type, const void *auth, const char *source, const char *target, xpc_object_t attributes,
    xpc_object_t *error)
{
	if (error != NULL)
		*error = NULL;
	if (auth == NULL || target == NULL || strlen(target) - 1 >= 1024)
		return EINVAL;
	if (type != 3 && (source == NULL || strlen(source) - 1 >= 1024))
		return EINVAL;

	xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0), reply = NULL;
	if (msg == NULL)
		return ENOMEM;
	xpc_dictionary_set_uint64(msg, "SECINITD_MESSAGE_TYPE_KEY", type);
	xpc_dictionary_set_data(msg, "FILEOP_REQUEST_AUTHORIZATION", auth, 32);
	if (type != 3)
		xpc_dictionary_set_string(msg, "FILEOP_REQUEST_SOURCE", source);
	xpc_dictionary_set_string(msg, "FILEOP_REQUEST_TARGET", target);
	if (type == 3)
		xpc_dictionary_set_value(msg, "FILEOP_REQUEST_ATTRIBUTES", attributes);

	int32_t status = 1;	/* EPERM: no pipe */
	xpc_pipe_t pipe = xpc_pipe_create("com.apple.secinitd.fileoperations", 4);
	if (pipe != NULL) {
		status = xpc_pipe_routine(pipe, msg, &reply) == 0 ? 0 : EIO;
		xpc_release(pipe);
	}
	if (reply != NULL) {
		status = (int32_t)xpc_dictionary_get_int64(reply, "FILEOP_REPLY_OSSTATUS");
		if (error != NULL) {
			size_t len = 0;
			const void *data = xpc_dictionary_get_data(reply, "FILEOP_REPLY_ERROR", &len);
			if (data != NULL && len != 0)
				*error = xpc_data_create(data, len);
		}
		xpc_release(reply);
	}
	xpc_release(msg);
	return status;
}

int32_t
libsecinit_fileoperation_symlink(const void *auth, const char *source, const char *target, xpc_object_t *error)
{
	return fileop(1, auth, source, target, NULL, error);
}

int32_t
libsecinit_fileoperation_save(const void *auth, const char *source, const char *target, xpc_object_t *error)
{
	return fileop(2, auth, source, target, NULL, error);
}

int32_t
libsecinit_fileoperation_set_attributes(const void *auth, const char *target, xpc_object_t attributes,
    xpc_object_t *error)
{
	return fileop(3, auth, NULL, target, attributes, error);
}
