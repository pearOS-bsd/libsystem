/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Known trackers: nehelper has the list of domains, kept as a trie (read from its file when the program may, or
 * built here from what nehelper sends), and a socket that goes to one of them is marked so.
 */
#include <sys/socket.h>
#include <ctype.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <notify.h>
#include <os/lock.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include "ne.h"
#include "trie.h"

#define INFO_PATH	"/private/var/db/com.apple.networkextension.tracker-info"
#define INFO_READY	"com.apple.nehelper.tracker-info-ready"
#define SO_MARK_KNOWN_TRACKER	0x1125
#define DELEGATE	12
#define MAX_DOMAIN	254

extern int sandbox_check(pid_t, const char *, int, ...);
extern bool ne_session_set_socket_tracker_attributes(int, const char *, const char *, const char *);

/*
 * What the trie keeps for a domain (ne_tracker_context): two bytes of flags (web list, application list, may be
 * blocked) and, from bit four, a length; then the domain and its owner.
 */
enum { WEB_LIST = 1, APP_LIST = 2, CAN_BLOCK = 4 };

bool
ne_tracker_context_is_from_web_list(const uint8_t *context)
{
	return context != NULL && (context[0] & WEB_LIST) != 0;
}

bool
ne_tracker_context_is_from_app_list(const uint8_t *context)
{
	return context != NULL && (context[0] & APP_LIST) != 0;
}

bool
ne_tracker_context_can_block_request(const uint8_t *context)
{
	return context != NULL && (context[0] & CAN_BLOCK) != 0;
}

static uint16_t
header_of(const void *context)
{
	uint16_t h;

	memcpy(&h, context, 2);
	return h;
}

const char *
ne_tracker_context_get_domain(const void *context)
{
	return context != NULL && header_of(context) >= 16 ? (const char *)context + 2 : NULL;
}

const char *
ne_tracker_context_get_domain_owner(const void *context)
{
	if (context == NULL || header_of(context) < 16)
		return NULL;
	const char *domain = (const char *)context + 2;
	size_t n = strlen(domain);

	return n + 1 == (size_t)(header_of(context) >> 4) ? NULL : domain + n + 1;
}

/* the notification's state is the time of the list */
bool
ne_tracker_check_info_changed(void)
{
	static struct ne_notify ready = NE_NOTIFY;
	static uint64_t seen;
	uint64_t now = ne_notify_state(&ready, INFO_READY);

	if (now == seen)
		return false;
	seen = now;
	return true;
}

void
ne_tracker_clear_cache(ne_trie_t *trie)
{
	if (trie != NULL)
		ne_trie_free(trie);
}

/* the domains, in the order given; the trie is searched from the end of a name */
void
ne_tracker_build_trie(ne_trie_t *trie, xpc_object_t domains, xpc_object_t dictionary, size_t prefixes, size_t bytes,
    int fd, double stamp)
{
	if (domains == NULL || xpc_get_type(domains) != XPC_TYPE_ARRAY || xpc_array_get_count(domains) == 0 ||
	    prefixes == 0 || bytes == 0 || dictionary == NULL || xpc_get_type(dictionary) != XPC_TYPE_DICTIONARY ||
	    xpc_dictionary_get_count(dictionary) == 0)
		return;
	if (!ne_trie_init(trie, prefixes, xpc_array_get_count(domains),
	    bytes + 4 * xpc_dictionary_get_count(dictionary), fd, stamp, 0))
		return;
	xpc_array_apply(domains, ^bool(size_t i, xpc_object_t v) {
		static uint8_t context[0x200];
		const char *domain = xpc_string_get_string_ptr(v);
		xpc_object_t info = domain != NULL ? xpc_dictionary_get_dictionary(dictionary, domain) : NULL;

		if (info == NULL)
			return true;
		const char *owner = xpc_dictionary_get_string(info, "owner");
		int flags = (xpc_dictionary_get_bool(info, "is-web-list") ? WEB_LIST : 0) |
		    (xpc_dictionary_get_bool(info, "is-app-list") ? APP_LIST : 0) |
		    (xpc_dictionary_get_bool(info, "can-block-request") ? CAN_BLOCK : 0);
		size_t d = strlen(domain), o = owner != NULL ? strlen(owner) : 0, length = 0;
		if (d + o < MAX_DOMAIN * 2 - 1) {
			memcpy(context + 2, domain, d);
			context[2 + d] = 0;
			if (o != 0)
				memcpy(context + 3 + d, owner, o);
			size_t n = d + 1 + o;
			context[2 + n] = 0;
			uint16_t header = (uint16_t)((n << 4) + 16 + flags);
			memcpy(context, &header, 2);
			length = n + 5;
		}
		ne_trie_insert(trie, domain, d, context, length, 1);
		return true;
	});
	if (fd >= 0)
		ne_trie_save_to_file(trie);
}

static xpc_object_t
request(uint64_t command)
{
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);

	xpc_dictionary_set_uint64(m, "delegate-class-id", DELEGATE);
	xpc_dictionary_set_uint64(m, "tracker-command", command);
	return m;
}

/* the reply when nehelper answered without an error; releases the request */
static xpc_object_t
ask(xpc_object_t m)
{
	xpc_object_t reply = NEHelperCopyResponse(m);

	xpc_release(m);
	if (reply != NULL && (xpc_get_type(reply) != XPC_TYPE_DICTIONARY ||
	    xpc_dictionary_get_int64(reply, "result-code") != 0)) {
		xpc_release(reply);
		reply = NULL;
	}
	return reply;
}

/*
 * The trie, up to date: true when it can be searched.  denied, when given, is set when the file is there but the
 * program may not see it.
 */
bool
ne_tracker_build_cache(ne_trie_t *trie, bool *denied)
{
	/* true at first, as in Apple's (the byte is in __data): without a notification the file is still read once */
	static bool ok = true;
	bool changed = ne_tracker_check_info_changed();

	if (!changed && (trie->memory != NULL || !ok))
		return trie->memory != NULL || ok;
	ne_trie_free(trie);
	if (sandbox_check(getpid(), "file-read-data", 1, INFO_PATH) == 0 &&
	    sandbox_check(getpid(), "file-read-metadata", 1, INFO_PATH) == 0) {
		int fd = open(INFO_PATH, O_RDONLY);
		if (fd < 0)
			return ok = false;
		ok = ne_trie_init_from_file(trie, fd, NULL);
		close(fd);
		return ok;
	}
	if (denied != NULL) {
		int fd = open(INFO_PATH, O_RDONLY);
		if (fd >= 0)
			close(fd);
		else if (errno != ENOENT)
			*denied = true;
	}
	xpc_object_t reply = ask(request(1));
	ok = false;
	if (reply != NULL) {
		ne_tracker_build_trie(trie, xpc_dictionary_get_value(reply, "sorted-domains"),
		    xpc_dictionary_get_value(reply, "domain-dictionary"),
		    xpc_dictionary_get_int64(reply, "unique-prefix-count"),
		    xpc_dictionary_get_int64(reply, "total-byte-count"), -1, 0);
		ok = true;
		xpc_release(reply);
	}
	return ok;
}

static bool
of_an_application(const char *context, size_t length)
{
	return context != NULL && (context[0] & APP_LIST) != 0;
}

/* the first of the names that is a tracker of applications, or below one */
bool
ne_tracker_domain_is_known_tracker(const char **domains, int count, const char **owner, int *index)
{
	static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
	static ne_trie_t trie;
	static char name[MAX_DOMAIN + 1];
	bool found = false;

	os_unfair_lock_lock(&lock);
	if (ne_tracker_build_cache(&trie, NULL))
		for (int i = 0; i < count && !found; i++) {
			if (domains[i] == NULL)
				continue;
			int n = (int)strlen(domains[i]);
			if (n > 0 && domains[i][n - 1] == '.')
				n--;
			if (n <= 0 || n > MAX_DOMAIN)
				continue;
			for (int j = 0; j < n; j++)
				name[j] = tolower((unsigned char)domains[i][j]);
			name[n] = '\0';
			const char *context = NULL;
			size_t length = 0;
			if (ne_trie_search(&trie, name, n, &context, &length, 1, 1, '.', NULL, of_an_application) == 0xffff)
				continue;
			if (owner != NULL && context != NULL && length != 0)
				*owner = ne_tracker_context_get_domain_owner(context);
			if (index != NULL)
				*index = i;
			found = true;
		}
	os_unfair_lock_unlock(&lock);
	return found;
}

/* the list as nehelper has it */
xpc_object_t
ne_tracker_get_ddg_dictionary(void)
{
	xpc_object_t reply = ask(request(1)), result = NULL;

	if (reply != NULL) {
		xpc_object_t d = xpc_dictionary_get_value(reply, "domain-dictionary");
		if (d != NULL && xpc_get_type(d) == XPC_TYPE_DICTIONARY && xpc_dictionary_get_count(d) != 0)
			result = xpc_copy(d);
		xpc_release(reply);
	}
	return result;
}

xpc_object_t
ne_tracker_lookup_app_domains(const char *bundle_identifier)
{
	xpc_object_t result = NULL;

	if (bundle_identifier == NULL)
		return NULL;
	xpc_object_t m = request(2);
	xpc_dictionary_set_string(m, "bundle-id", bundle_identifier);
	xpc_object_t reply = ask(m);
	if (reply != NULL) {
		xpc_object_t a = xpc_dictionary_get_value(reply, "sorted-domains");
		if (a != NULL && xpc_get_type(a) == XPC_TYPE_ARRAY)
			result = xpc_copy(a);
		xpc_release(reply);
	}
	return result;
}

void
ne_tracker_set_test_domains(xpc_object_t domains)
{
	if (domains == NULL || xpc_get_type(domains) != XPC_TYPE_ARRAY)
		return;
	xpc_object_t m = request(1);
	xpc_dictionary_set_value(m, "test-domains", domains);
	xpc_object_t reply = ask(m);
	if (reply != NULL)
		xpc_release(reply);
}

/*
 * Whether a domain name is well formed.  With an encoder and an output buffer, labels that are not ASCII are
 * encoded by it, and out_length is how much was written.
 */
bool
ne_tracker_validate_domain(const char *domain, int length, int (*encode)(const char *, int, char *, int),
    char *out, int size, int *out_length)
{
	static char copy[MAX_DOMAIN];

	if (length <= 0 || length >= MAX_DOMAIN)
		return false;
	memcpy(copy, domain, length);
	copy[length] = '\0';
	bool encodes = encode != NULL && out != NULL && size > 0;
	char *next = copy, *label, *p = out;
	int room = size;

	while ((label = strsep(&next, ".")) != NULL) {
		int n = (int)strlen(label);
		if (n >= 64 || label[0] == '-' || (n > 0 && label[n - 1] == '-'))
			return false;
		bool other = false;
		for (int i = 0; i < n; i++) {
			unsigned char c = label[i];
			if (c >= 0x80) {
				if (!encodes)
					return false;
				other = true;
			} else if (c != '-' && !isalnum(c))
				return false;
		}
		if (!other) {
			/* copied only after something had to be encoded */
			if (p > out) {
				if (room <= 0 || room <= n)
					return false;
				*p++ = '.';
				memcpy(p, label, n);
				p += n;
				room -= n + 1;
			}
			continue;
		}
		if (p > out) {
			if (room <= 0)
				return false;
			*p++ = '.';
			room--;
		} else {
			/* what came before, as it was */
			int before = (int)(label - copy);
			if (room - before < 0)
				return false;
			room -= before;
			memcpy(p, domain, before);
			p += before;
		}
		int written = encode(label, n, p, size);
		if (written < 1 || written > 63 || room - written < 0)
			return false;
		room -= written;
		p += written;
	}
	if (out_length != NULL)
		*out_length = size - room;
	return true;
}

/* mark the socket: is its destination a tracker, and which of its names */
int
ne_socket_set_domains(int fd, const char **domains, int count)
{
	const char *owner = NULL, *tracker = NULL;
	int mark = 0, index = -1;

	if (domains == NULL || fd < 0 || count < 1 || domains[0] == NULL || domains[0][0] == '\0')
		return EINVAL;
	if (ne_tracker_domain_is_known_tracker(domains, count, &owner, &index)) {
		mark = 1;
		if (index > 0 && index < count)
			tracker = domains[index];
	} else if (!ne_tracker_validate_domain(domains[0], (int)strlen(domains[0]), NULL, NULL, 0, NULL))
		return EINVAL;
	int r = setsockopt(fd, SOL_SOCKET, SO_MARK_KNOWN_TRACKER, &mark, sizeof(mark));
	if (r != 0)
		return r;
	return ne_session_set_socket_tracker_attributes(fd, domains[0], owner, tracker) ? 0 : EINVAL;
}

void
ne_print_backtrace(void)
{
	void *frames[128];
	int n = backtrace(frames, 128);
	char **names = backtrace_symbols(frames, n);

	for (int i = 0; names != NULL && i < n; i++)
		syslog(LOG_ERR, "    %s", names[i]);
	free(names);
}
