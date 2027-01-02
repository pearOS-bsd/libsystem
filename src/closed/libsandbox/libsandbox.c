/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * /usr/lib/libsandbox.1.dylib: the parameters and profiles that sandbox_init() (libsystem_sandbox) and sandbox-exec use.  The calls, the structures
 * and the error texts are those of macOS 26.7.2 (disassembly and test/policy_test.c).
 *
 * sbpl.c compiles the profile to the byte code of Sandbox.kext, which darwinator evaluates; the profile runs in TinyScheme, as in Apple's
 * library, so it may import and define.  A profile given as text that does not compile becomes an opaque blob, the text and the
 * parameters, and the process is then NOT restricted by it; sandbox_compile_entitlements reports the error.  docs/development/SEATBELT.md.
 */
#include <errno.h>
#include <stdbool.h>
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
bytecode_profile(void *bytes, size_t size, char **error)
{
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

/* dir: where import looks first, NULL: the system's folders */
static struct profile *
compile(const char *text, const char *dir, const struct params *params, char **error)
{
	const char *wrong = syntax(text);

	if (wrong != NULL) {
		fail(error, "%s%s", wrong, "");
		return NULL;
	}
	void *bytes;
	size_t size;
	char *why = NULL;
	struct sbpl_input in = { .text = text, .dir = dir, .params = params != NULL ? params->items : NULL,
	    .count = params != NULL ? params->count : 0 };

	if (sbpl_compile_input(&in, &bytes, &size, &why) == 0)
		return bytecode_profile(bytes, size, error);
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
	return compile(string, NULL, params, error);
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
	char dir[1024];
	snprintf(dir, sizeof(dir), "%s", name[0] == '/' ? name : "");
	if (strrchr(dir, '/') != NULL)
		*strrchr(dir, '/') = 0;
	struct profile *p = compile(text, dir[0] != 0 ? dir : NULL, params, error);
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

/* ---- the entitlements as *entitlements*, the alist the App Sandbox profile reads ---- */

typedef void *xpc_object_t;
typedef const struct _xpc_type_s *xpc_type_t;
extern xpc_type_t xpc_get_type(xpc_object_t);
extern const struct _xpc_type_s _xpc_type_bool, _xpc_type_string, _xpc_type_int64, _xpc_type_uint64, _xpc_type_array, _xpc_type_dictionary;
extern bool xpc_bool_get_value(xpc_object_t);
extern const char *xpc_string_get_string_ptr(xpc_object_t);
extern int64_t xpc_int64_get_value(xpc_object_t);
extern uint64_t xpc_uint64_get_value(xpc_object_t);
extern size_t xpc_array_get_count(xpc_object_t);
extern xpc_object_t xpc_array_get_value(xpc_object_t, size_t);
extern bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));

struct text { char *p; size_t n, cap; bool failed; };

static void
put(struct text *t, const char *s, size_t len)
{
	if (t->failed)
		return;
	if (t->n + len + 1 > t->cap) {
		size_t cap = (t->n + len + 1) * 2;
		char *p = realloc(t->p, cap);

		if (p == NULL) {
			t->failed = true;
			return;
		}
		t->p = p;
		t->cap = cap;
	}
	memcpy(t->p + t->n, s, len);
	t->n += len;
	t->p[t->n] = 0;
}

static void
put_string(struct text *t, const char *s)
{
	put(t, "\"", 1);
	for (; *s != 0; s++) {
		if (*s == '"' || *s == '\\')
			put(t, "\\", 1);
		put(t, s, 1);
	}
	put(t, "\"", 1);
}

static void put_value(struct text *, xpc_object_t, int);

/* a dictionary is an alist; the value of a pair of an array is the rest of the pair: (key a b) */
static void
put_dictionary(struct text *t, xpc_object_t d, int depth)
{
	put(t, "(", 1);
	xpc_dictionary_apply(d, ^bool(const char *key, xpc_object_t v) {
		put(t, "(", 1);
		put_string(t, key);
		put(t, " . ", 3);
		put_value(t, v, depth + 1);
		put(t, ")", 1);
		return true;
	});
	put(t, ")", 1);
}

static void
put_value(struct text *t, xpc_object_t v, int depth)
{
	xpc_type_t type = xpc_get_type(v);
	char number[32];

	if (depth > 16)
		put(t, "#f", 2);
	else if (type == &_xpc_type_bool)
		put(t, xpc_bool_get_value(v) ? "#t" : "#f", 2);
	else if (type == &_xpc_type_string)
		put_string(t, xpc_string_get_string_ptr(v));
	else if (type == &_xpc_type_int64 || type == &_xpc_type_uint64) {
		long long n = type == &_xpc_type_int64 ? xpc_int64_get_value(v) : (long long)xpc_uint64_get_value(v);

		put(t, number, snprintf(number, sizeof(number), "%lld", n));
	} else if (type == &_xpc_type_array) {
		put(t, "(", 1);
		for (size_t i = 0; i < xpc_array_get_count(v); i++) {
			put(t, " ", 1);
			put_value(t, xpc_array_get_value(v, i), depth + 1);
		}
		put(t, ")", 1);
	} else if (type == &_xpc_type_dictionary)
		put_dictionary(t, v, depth);
	else
		put(t, "#f", 2);
}

/*
 * The profile of an App Sandbox: the profiles of paths (application.sb and what secinitd adds), run with *entitlements*.  secinitd
 * calls this with the entitlements of the program as an xpc dictionary.
 */
struct profile *
sandbox_compile_entitlements(const char *const *paths, const struct params *params, xpc_object_t entitlements, char **error)
{
	struct text t = { 0 };
	struct profile *p = NULL;
	void *bytes;
	size_t size;
	char *why = NULL, dir[1024] = "";

	if (error != NULL)
		*error = NULL;
	if (entitlements != NULL && xpc_get_type(entitlements) == &_xpc_type_dictionary)
		put_dictionary(&t, entitlements, 0);
	else
		put(&t, "()", 2);
	if (t.failed || paths == NULL) {
		fail(error, "%s%s", strerror(t.failed ? ENOMEM : EINVAL), "");
		free(t.p);
		return NULL;
	}
	if (paths[0] != NULL && strrchr(paths[0], '/') != NULL)
		snprintf(dir, sizeof(dir), "%.*s", (int)(strrchr(paths[0], '/') - paths[0]), paths[0]);
	struct sbpl_input in = { .files = paths, .dir = dir[0] != 0 ? dir : NULL, .params = params != NULL ? params->items : NULL,
	    .count = params != NULL ? params->count : 0, .entitlements = t.p };

	if (sbpl_compile_input(&in, &bytes, &size, &why) == 0)
		p = bytecode_profile(bytes, size, error);
	else
		fail(error, "%s%s", why != NULL ? why : "the profile cannot be compiled", "");
	free(why);
	free(t.p);
	return p;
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
