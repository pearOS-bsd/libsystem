/* SPDX-License-Identifier: BSD-2-Clause */
/* The sandbox extensions the daemon's tokens give: consumed once per persona and path, counted, released with the last user. */
#include "cm.h"

struct extension {
	struct extension *next;
	char *persona, *path;
	int64_t handle;
	int64_t key;		/* 0 for a permanent one */
	int64_t uses;		/* -1 permanent */
};

static struct extension *extensions;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int64_t next_key = 1;

/* returns the key of the temporary extension (revoke takes it), 0 for a permanent one, -1 on failure */
EXPORT int64_t
container_sandbox_extension_consume(const char *token, const char *path, const char *persona, bool permanent)
{
	struct extension *e;
	int64_t handle, key = -1;
	int saved;

	if (token == NULL || path == NULL) return -1;
	if (persona == NULL) persona = "default";
	pthread_mutex_lock(&lock);
	for (e = extensions; e; e = e->next)
		if (strcmp(e->persona, persona) == 0 && strcmp(e->path, path) == 0) break;
	if (e) {
		if (e->uses != -1) e->uses = permanent ? -1 : e->uses + 1;
		key = e->key;
	} else if ((handle = sandbox_extension_consume(token)) >= 0 && (e = calloc(1, sizeof(*e))) != NULL) {
		e->persona = strdup(persona);
		e->path = strndup(path, 0x400);
		e->handle = handle;
		e->uses = permanent ? -1 : 1;
		e->key = permanent ? 0 : next_key;
		next_key++;
		e->next = extensions;
		extensions = e;
		key = e->key;
	}
	saved = errno;
	pthread_mutex_unlock(&lock);
	errno = saved;
	return key;
}

EXPORT bool
container_sandbox_extension_revoke(const char *persona, int64_t key)
{
	struct extension **p, *e;

	if (key <= 0) return true;
	if (persona == NULL) persona = "default";
	pthread_mutex_lock(&lock);
	for (p = &extensions; (e = *p) != NULL; p = &e->next) {
		if (e->key != key || strcmp(e->persona, persona) != 0 || e->uses <= 0) continue;
		if (--e->uses == 0) {
			sandbox_extension_release(e->handle);
			*p = e->next;
			free(e->persona);
			free(e->path);
			free(e);
		}
		break;
	}
	pthread_mutex_unlock(&lock);
	return true;
}

EXPORT char *
container_sandbox_issue_custom_extension(const char *ext_class, const cm_audit_token *process, const char *path)
{
	extern char *sandbox_extension_issue_file_to_process(const char *, const char *, uint32_t, cm_audit_token);
	extern const uint32_t SANDBOX_EXTENSION_CANONICAL;
	char *token;

	token = process ? sandbox_extension_issue_file_to_process(ext_class, path, SANDBOX_EXTENSION_CANONICAL, *process)
	    : sandbox_extension_issue_file(ext_class, path, SANDBOX_EXTENSION_CANONICAL);
	if (token == NULL) syslog(LOG_ERR, "sandbox_extension_issue_file failed for class %s at path [%s]: %d", ext_class, path, errno);
	return token;
}

EXPORT char *
container_sandbox_issue_extension(const cm_audit_token *process, const char *path)
{
	extern const char *const APP_SANDBOX_READ_WRITE;

	return container_sandbox_issue_custom_extension(APP_SANDBOX_READ_WRITE, process, path);
}
