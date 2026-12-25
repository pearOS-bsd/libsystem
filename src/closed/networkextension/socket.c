/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The attributes of a socket (who it works for), kept by the kernel for network policy: SO_NECP_ATTRIBUTES, a list of
 * one byte of type, four of length and the value; and SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED.
 */
#include <sys/socket.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "ne.h"

#define NECP_ATTRIBUTES		0x1109
#define NON_APP_INITIATED	0x1126

enum { ATTR_DOMAIN = 7, ATTR_ACCOUNT = 8, ATTR_DOMAIN_OWNER = 11, ATTR_TRACKER_DOMAIN = 12, ATTR_CONTEXT = 13 };

/* a domain without its last dot (in one static buffer, as macOS does it) */
static const char *
trim_domain(const char *s)
{
	static char buffer[254];
	size_t n = strlen(s);

	if (n < 2 || s[n - 1] != '.')
		return s;
	n = n - 1 < 253 ? n - 1 : 253;
	strncpy(buffer, s, n);
	buffer[n] = 0;
	return buffer;
}

static size_t
room(const char *s)
{
	return s == NULL ? 0 : strlen(s) + 6;
}

static uint8_t *
put(uint8_t *p, uint8_t type, const char *s)
{
	uint32_t n = (uint32_t)strlen(s) + 1;

	*p = type;
	memcpy(p + 1, &n, 4);
	memcpy(p + 5, s, n);
	return p + 5 + n;
}

struct attribute {
	uint8_t type;
	const char *value;
	bool domain;
};

/* the room is computed from the strings before they are trimmed: what is left stays zero */
static bool
set_attributes(int fd, const struct attribute *a, int count)
{
	size_t size = 0;

	if (fd == -1)
		return false;
	for (int i = 0; i < count; i++)
		size += room(a[i].value);
	if (size == 0)
		return true;
	uint8_t *buffer = calloc(1, size), *p = buffer;
	if (buffer == NULL)
		return false;
	for (int i = 0; i < count; i++)
		if (a[i].value != NULL)
			p = put(p, a[i].type, a[i].domain ? trim_domain(a[i].value) : a[i].value);
	bool ok = setsockopt(fd, SOL_SOCKET, NECP_ATTRIBUTES, buffer, (socklen_t)size) == 0;
	free(buffer);
	return ok;
}

bool
ne_session_set_socket_attributes(int fd, const char *domain, const char *account)
{
	struct attribute a[] = { { ATTR_DOMAIN, domain, true }, { ATTR_ACCOUNT, account, false } };
	return set_attributes(fd, a, 2);
}

bool
ne_session_set_socket_tracker_attributes(int fd, const char *domain, const char *owner, const char *tracker)
{
	struct attribute a[] = { { ATTR_DOMAIN, domain, true }, { ATTR_DOMAIN_OWNER, owner, false },
	    { ATTR_TRACKER_DOMAIN, tracker, true } };
	return set_attributes(fd, a, 3);
}

/* no context removes it: an attribute of length zero */
bool
ne_session_set_socket_context_attribute(int fd, const char *context)
{
	if (fd == -1)
		return false;
	size_t size = context == NULL ? 5 : strlen(context) + 6;
	uint8_t *buffer = calloc(1, size);
	if (buffer == NULL)
		return false;
	if (context != NULL)
		put(buffer, ATTR_CONTEXT, context);
	else
		buffer[0] = ATTR_CONTEXT;
	bool ok = setsockopt(fd, SOL_SOCKET, NECP_ATTRIBUTES, buffer, (socklen_t)size) == 0;
	free(buffer);
	return ok;
}

/* a copy of the first attribute of a type, or NULL */
static char *
copy_attribute(const uint8_t *buffer, uint32_t size, uint8_t type)
{
	for (uint32_t at = 0; at < size;) {
		uint32_t n;
		if (at + 5 > size)
			break;
		memcpy(&n, buffer + at + 1, 4);
		if (buffer[at] == type) {
			if (n > size - at - 5)
				break;
			char *s = calloc(n + 1, 1);
			if (s != NULL)
				memcpy(s, buffer + at + 5, n);
			return s;
		}
		at += n + 5;
	}
	return NULL;
}

static bool
copy_attributes(int fd, char **out[], const uint8_t *types, int count, uint8_t *buffer, socklen_t size)
{
	bool wanted = false;

	if (fd == -1)
		return false;
	for (int i = 0; i < count; i++)
		wanted |= out[i] != NULL;
	if (!wanted)
		return true;
	if (getsockopt(fd, SOL_SOCKET, NECP_ATTRIBUTES, buffer, &size) != 0)
		return false;
	for (int i = 0; i < count; i++)
		if (out[i] != NULL && size != 0) {
			char *s = copy_attribute(buffer, size, types[i]);
			if (s != NULL)
				*out[i] = s;
		}
	return true;
}

bool
ne_session_copy_socket_attributes(int fd, char **domain, char **account)
{
	static const uint8_t types[] = { ATTR_DOMAIN, ATTR_ACCOUNT };
	char **out[] = { domain, account };
	uint8_t buffer[0x100];
	return copy_attributes(fd, out, types, 2, buffer, sizeof(buffer));
}

bool
ne_session_copy_socket_domain_attributes(int fd, char **domain, char **owner, char **tracker, char **context)
{
	static const uint8_t types[] = { ATTR_DOMAIN, ATTR_DOMAIN_OWNER, ATTR_TRACKER_DOMAIN, ATTR_CONTEXT };
	char **out[] = { domain, owner, tracker, context };
	uint8_t buffer[0x300] = { 0 };

	/* macOS does not ask the kernel when only the context is wanted */
	if (fd != -1 && domain == NULL && owner == NULL && tracker == NULL)
		return true;
	return copy_attributes(fd, out, types, 4, buffer, sizeof(buffer));
}

/* kind 1: the developer's attribution, which forgets the website; 2: the user's */
int
ne_socket_set_attribution(int fd, int kind)
{
	int mark = kind == 2;

	if (fd < 0)
		return EINVAL;
	int r = setsockopt(fd, SOL_SOCKET, NON_APP_INITIATED, &mark, sizeof(mark));
	if (r != 0)
		return r;
	if (kind == 1 && !ne_session_set_socket_context_attribute(fd, NULL))
		return EINVAL;
	return 0;
}

int
ne_socket_set_website_attribution(int fd, const char *website)
{
	int mark = 1;

	if (fd < 0 || website == NULL)
		return EINVAL;
	int r = setsockopt(fd, SOL_SOCKET, NON_APP_INITIATED, &mark, sizeof(mark));
	if (r != 0)
		return r;
	return ne_session_set_socket_context_attribute(fd, website) ? 0 : EINVAL;
}

int
ne_socket_set_is_app_initiated(int fd, int initiated)
{
	return ne_socket_set_attribution(fd, 2 - initiated);
}
