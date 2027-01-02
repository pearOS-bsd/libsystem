/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * /usr/lib/libsandbox.1.dylib: the parameters and profiles that sandbox_init() (libsystem_sandbox) and sandbox-exec use.  The calls, the structures
 * and the error texts are those of macOS 26.7.2 (disassembly and test/policy_test.c).
 *
 * sbpl.c compiles the profile to the byte code of Sandbox.kext, which darwinator evaluates.  It compiles rules, not Scheme procedures: a
 * profile that it cannot compile (Apple's own profiles) becomes an opaque blob, the text and the parameters, and the process is then NOT
 * restricted by it.  docs/development/SEATBELT.md.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sbpl.h"

int __sandbox_ms(const char *, int, void *);
#define	MS(n, a)	__sandbox_ms("Sandbox", (n), (void *)(a))
#define	U(p)		((uint64_t)(uintptr_t)(p))

const char SANDBOX_BUILD_ID[] = "pearOS";

/* count: the strings in items (two a parameter); the strings are the caller's */
struct params { const char **items; size_t count, capacity; };
/* a built in profile has a name and no byte code */
struct profile { char *name; void *bytecode; size_t length; };

struct params *
sandbox_create_params(void)
{
	struct params *p = malloc(sizeof(*p));

	if (p == NULL)
		return NULL;
	if ((p->items = malloc(2 * sizeof(char *))) == NULL) {
		free(p);
		return NULL;
	}
	p->count = 0;
	p->capacity = 2;
	return p;
}

int
sandbox_set_param(struct params *p, const char *key, const char *value)
{
	if (key == NULL || value == NULL) {
		errno = EINVAL;
		return -1;
	}
	for (size_t i = 0; i < p->count; i += 2)
		if (strcmp(p->items[i], key) == 0) {
			p->items[i + 1] = value;
			return 0;
		}
	if (p->count == p->capacity) {
		const char **items = reallocf(p->items, 2 * p->capacity * sizeof(char *));

		if (items == NULL) {
			errno = ENOMEM;
			p->items = NULL;
			p->count = p->capacity = 0;
			return -1;
		}
		p->items = items;
		p->capacity *= 2;
	}
	p->items[p->count] = key;
	p->items[p->count + 1] = value;
	p->count += 2;
	return 0;
}

void
sandbox_free_params(struct params *p)
{
	if (p != NULL) {
		free(p->items);
		free(p);
	}
}

/* ---- the compiler ---- */

static void
fail(char **error, const char *fmt, const char *a, const char *b)
{
	if (error != NULL && asprintf(error, fmt, a, b) < 0)
		*error = NULL;
}

/* the syntax of a profile: NULL, or what is wrong with it */
static const char *
syntax(const char *s)
{
	int depth = 0, versioned = 0;

	for (; *s != 0; s++) {
		if (*s == ';') {
			while (s[1] != 0 && s[1] != '\n')
				s++;
		} else if (*s == '"') {
			for (s++; *s != 0 && *s != '"'; s++)
				if (*s == '\\' && s[1] != 0)
					s++;
			if (*s == 0)
				return "Error reading string\n";
		} else if (*s == '#' && s[1] == '\\' && s[2] != 0) {
			s += 2;		/* a character, a parenthesis too */
		} else if (*s == '(') {
			if (depth++ == 0) {
				const char *w = s + 1;

				w += strspn(w, " \t\r\n");
				if (strncmp(w, "version", 7) == 0 && strchr(" \t\r\n", w[7]) != NULL)
					versioned = 1;
				else if (!versioned)
					return "no version specified\n";
			}
		} else if (*s == ')') {
			if (depth-- == 0)
				return "syntax error: illegal token\n";
		}
	}
	if (depth != 0)
		return "syntax error: expecting ')'\n";
	return versioned ? NULL : "no version specified\n";
}

/* the byte code; else "PSBX", the version of this format, then the text and each key and value, all with their NUL */
static struct profile *
compile(const char *text, const struct params *params, char **error)
{
	const char *wrong = syntax(text);

	if (wrong != NULL) {
		fail(error, "%s%s", wrong, "");
		return NULL;
	}
	void *bytes;
	size_t size;
	char *why = NULL;
	if (sbpl_compile(text, params != NULL ? params->items : NULL, params != NULL ? params->count : 0, &bytes, &size, &why) == 0) {
		struct profile *c = calloc(1, sizeof(*c));

		if (c == NULL) {
			free(bytes);
			fail(error, "%s%s", strerror(ENOMEM), "");
			return NULL;
		}
		c->bytecode = bytes;
		c->length = size;
		return c;
	}
	free(why);
	size_t length = 8 + strlen(text) + 1;
	for (size_t i = 0; params != NULL && i < params->count; i++)
		length += strlen(params->items[i]) + 1;
	struct profile *p = calloc(1, sizeof(*p));
	char *code = malloc(length), *o = code;
	if (p == NULL || code == NULL) {
		free(p);
		free(code);
		fail(error, "%s%s", strerror(ENOMEM), "");
		return NULL;
	}
	memcpy(o, "PSBX\1\0\0\0", 8);
	o += 8;
	o = stpcpy(o, text) + 1;
	for (size_t i = 0; params != NULL && i < params->count; i++)
		o = stpcpy(o, params->items[i]) + 1;
	p->bytecode = code;
	p->length = length;
	return p;
}

struct profile *
sandbox_compile_string(const char *string, const struct params *params, char **error)
{
	if (error != NULL)
		*error = NULL;
	return compile(string, params, error);
}

/* a name is looked up as NAME.sb in the folders of the system's profiles; a path from the root is opened as it is */
struct profile *
sandbox_compile_file(const char *name, const struct params *params, char **error)
{
	static const char *const dirs[] = { "/Library/Sandbox/Profiles", "/System/Library/Sandbox/Profiles", "/usr/share/sandbox" };
	FILE *f = NULL;

	if (error != NULL)
		*error = NULL;
	if (name[0] == 0) {
		fail(error, "%s%s", "path is empty", "");
		return NULL;
	}
	if (name[0] == '/') {
		if ((f = fopen(name, "r")) == NULL) {
			fail(error, "%s: %s", name, strerror(errno));
			return NULL;
		}
	} else {
		for (size_t i = 0; f == NULL && i < sizeof(dirs) / sizeof(dirs[0]); i++) {
			char path[1024];

			snprintf(path, sizeof(path), "%s/%s.sb", dirs[i], name);
			f = fopen(path, "r");
		}
		if (f == NULL) {
			fail(error, "%s: profile not found%s", name, "");
			return NULL;
		}
	}
	size_t size = 0, capacity = 0x1000, got = 0;
	char *text = malloc(capacity);
	while (text != NULL && (got = fread(text + size, 1, capacity - size - 1, f)) > 0) {
		size += got;
		if (size == capacity - 1)
			text = reallocf(text, capacity *= 2);
	}
	fclose(f);
	if (text == NULL) {
		fail(error, "%s%s", strerror(ENOMEM), "");
		return NULL;
	}
	text[size] = 0;
	struct profile *p = compile(text, params, error);
	free(text);
	return p;
}

struct profile *
sandbox_compile_named(const char *name, const struct params *params, char **error)
{
	uint64_t a[] = { U(name) };

	if (error != NULL)
		*error = NULL;
	if (MS(0x16, a) != 0)
		return sandbox_compile_file(name, params, error);
	struct profile *p = calloc(1, sizeof(*p));
	if (p == NULL || (p->name = strdup(name)) == NULL) {
		free(p);
		fail(error, "%s%s", strerror(ENOMEM), "");
		return NULL;
	}
	return p;
}

/* the profile that the entitlements of an App Sandbox give: the App Sandbox profile is not written, every one allows everything */
struct profile *
sandbox_compile_entitlements(const void *entitlements, const struct params *params, const void *extra, char **error)
{
	if (error != NULL)
		*error = NULL;
	return compile("(version 1)(allow default)", params, error);
}

void
sandbox_free_profile(struct profile *p)
{
	if (p != NULL) {
		free(p->name);
		free(p->bytecode);
		free(p);
	}
}

int
sandbox_apply_container(struct profile *p, const char *container)
{
	uint64_t length = container != NULL ? strlen(container) + 1 : 0;

	if (p->name != NULL) {
		uint64_t a[] = { U(p->name), U(container), length };

		return MS(1, a);
	}
	uint64_t a[] = { U(p->bytecode), p->length, U(container), length };
	return MS(0, a);
}

int
sandbox_apply(struct profile *p)
{
	return sandbox_apply_container(p, NULL);
}

/* ---- profiles registered with the kernel under a name (call 0x3b) ---- */

int
sandbox_register_profile(struct profile *p, char **name)
{
	uint64_t size = 0x2a;

	if (name == NULL)
		return EINVAL;
	char *out = calloc(1, size);
	if (out == NULL)
		return ENOMEM;
	uint64_t a[] = { U(p->bytecode), p->length, U(out), U(&size) };
	int r = MS(0x3b, a);
	if (r != 0)
		free(out);
	else
		*name = out;
	return r;
}

int
sandbox_unregister_profile(const char *name)
{
	uint64_t length = strlen(name) + 1, a[] = { 0, 0, U(name), U(&length) };

	return MS(0x3b, a);
}

int
sandbox_unregister_all_profiles(void)
{
	uint64_t a[4] = { 0 };

	return MS(0x3b, a);
}

int
sandbox_register_sync_root(int fd)
{
	uint64_t a[] = { (uint64_t)(int64_t)fd };

	return MS(0x45, a) != 0 ? errno : 0;
}

/* ---- what needs sandboxd, the kernel's user state or its profile data: not there ---- */

static int
unsupported(void)
{
	errno = ENOTSUP;
	return -1;
}

int sandbox_inspect_pid(int pid, void *out, void *size) { return ENOTSUP; }
int sandbox_inspect_smemory(void *a, void *b) { return ENOTSUP; }	/* Apple's too */
int sandbox_container_paths_iterate_items(void *block) { return unsupported(); }
int sandbox_prepare_user_home_mount(int fd) { return unsupported(); }
int sandbox_exempt_from_network_approval_policy(const char *what) { return unsupported(); }
int sandbox_register_network_approval_policy_exemption_for_share(const char *share) { return unsupported(); }
int sandbox_set_user_state_item(void *a, void *b, void *c, void *d) { return ENOTSUP; }
int sandbox_set_user_state_item_with_persona(void *a, void *b, void *c, void *d, void *e) { return ENOTSUP; }
void *sandbox_user_state_item_buffer_create(void) { unsupported(); return NULL; }
int sandbox_user_state_item_buffer_destroy(void *buffer) { return buffer == NULL ? EINVAL : 0; }
int sandbox_user_state_item_buffer_send(void *buffer) { return buffer == NULL ? EINVAL : ENOTSUP; }
int sandbox_user_state_iterate_items(void *a, void *b) { return ENOTSUP; }
void *bundle_hardlink_verifier_allocate(void) { unsupported(); return NULL; }
void bundle_hardlink_verifier_free(void *v) { }
int bundle_hardlink_verifier_set_bundle_root_path(void *v, const char *path) { return unsupported(); }
int bundle_hardlink_verifier_set_bundle_root_fd(void *v, int fd) { return unsupported(); }
int bundle_hardlink_verifier_check_path(void *v, const char *path) { return unsupported(); }
int bundle_hardlink_verifier_check_fd(void *v, int fd) { return unsupported(); }
int bundle_hardlink_verifier_check_ftsent(void *v, void *entry) { return unsupported(); }
int bundle_hardlink_verifier_finalize(void *v) { return unsupported(); }
int bundle_integrity_scan_fd(int fd, int flags) { return unsupported(); }
