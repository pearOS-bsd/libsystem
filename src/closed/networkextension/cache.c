/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * What on-demand sessions cover, so that a connection is checked without asking anyone: nehelper gives one
 * dictionary, kept until its notification says it changed.
 */
#include <sys/socket.h>
#include <netinet/in.h>
#include <notify.h>
#include <os/lock.h>
#include <string.h>
#include <uuid/uuid.h>
#include "ne.h"

static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
static xpc_object_t master;
static int token = -1;

static void
store(xpc_object_t d)
{
	os_unfair_lock_lock(&lock);
	if (master != NULL) {
		xpc_release(master);
		master = NULL;
	}
	if (d != NULL && xpc_get_type(d) == XPC_TYPE_DICTIONARY)
		master = xpc_retain(d);
	os_unfair_lock_unlock(&lock);
}

/* done is signalled when the answer is in, or when there is nobody to ask */
static void
update(dispatch_semaphore_t done)
{
	xpc_connection_t helper = nehelper_copy_connection_for_delegate_class(1);

	if (helper == NULL) {
		if (done != NULL)
			dispatch_semaphore_signal(done);
		return;
	}
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(m, "delegate-class-id", 1);
	xpc_dictionary_set_uint64(m, "cache-command", 1);
	xpc_connection_send_message_with_reply(helper, m, nehelper_queue(), ^(xpc_object_t reply) {
		store(reply != NULL && xpc_get_type(reply) == XPC_TYPE_DICTIONARY ?
		    xpc_dictionary_get_value(reply, "result-data") : NULL);
		if (done != NULL)
			dispatch_semaphore_signal(done);
	});
	xpc_release(m);
	xpc_release(helper);
}

/* the dictionary, retained; called and returns with the lock held, which is let go while waiting */
static xpc_object_t
copy_locked(void)
{
	if (token == -1)
		notify_register_dispatch("com.apple.networkextension.ondemandcachechanged", &token, nehelper_queue(),
		    ^(int t) {
			os_unfair_lock_lock(&lock);
			bool ours = t == token;
			os_unfair_lock_unlock(&lock);
			if (ours)
				update(NULL);
		});
	if (master == NULL) {
		os_unfair_lock_unlock(&lock);
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		update(done);
		dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
		dispatch_release(done);
		os_unfair_lock_lock(&lock);
		if (master == NULL)
			return NULL;
	}
	return xpc_retain(master);
}

void
ne_session_clear_caches(void)
{
	ne_force_reset_uuid_cache();
	os_unfair_lock_lock(&lock);
	if (token != -1) {
		notify_cancel(token);
		token = -1;
	}
	if (master != NULL) {
		xpc_release(master);
		master = NULL;
	}
	os_unfair_lock_unlock(&lock);
}

static xpc_object_t
member(xpc_object_t d, const char *key, xpc_type_t type)
{
	if (d == NULL || xpc_get_type(d) != XPC_TYPE_DICTIONARY)
		return NULL;
	xpc_object_t v = xpc_dictionary_get_value(d, key);
	return v != NULL && (type == NULL || xpc_get_type(v) == type) ? v : NULL;
}

/* services / configuration UUID / session type */
static xpc_object_t
session_entry(xpc_object_t cache, const uuid_t id, int type)
{
	static const char *const names[] = { "vpn", "appvpn", "aovpn", "contentfilter", "pathcontroller",
	    "dnsproxy", "dnssettings", "apppush", "relay", "urlfilter", "hotspot-evaluation",
	    "hotspot-authentication" };
	char s[37];

	uuid_unparse_upper(id, s);
	xpc_object_t configuration = member(member(cache, "services", XPC_TYPE_DICTIONARY), s, XPC_TYPE_DICTIONARY);
	return member(configuration, type >= 1 && type <= 12 ? names[type - 1] : "<unknown>", NULL);
}

/* the rules of the service on one interface that are for this host name */
static xpc_object_t
domain_entry(xpc_object_t session, const char *host, const char *interface)
{
	if (host == NULL || session == NULL || host[0] == '\0')
		return NULL;
	xpc_object_t list = member(member(session, interface, XPC_TYPE_DICTIONARY), "service-domain-info",
	    XPC_TYPE_ARRAY);
	for (size_t i = 0; list != NULL && i < xpc_array_get_count(list); i++) {
		xpc_object_t entry = xpc_array_get_value(list, i);
		xpc_object_t domains = member(entry, "service-domains", XPC_TYPE_ARRAY);
		for (size_t j = 0; domains != NULL && j < xpc_array_get_count(domains); j++) {
			const char *domain = xpc_array_get_string(domains, j);
			if (domain != NULL && strstr(host, domain) != NULL)
				return entry;
		}
	}
	return NULL;
}

static const uint8_t *
element(xpc_object_t array, size_t i, size_t need)
{
	xpc_object_t v = xpc_array_get_value(array, i);

	if (v == NULL || xpc_get_type(v) != XPC_TYPE_DATA || xpc_data_get_length(v) < need)
		return NULL;
	return xpc_data_get_bytes_ptr(v);
}

bool
ne_session_address_matches_subnets(const struct sockaddr *address, xpc_object_t subnets)
{
	if (address == NULL || subnets == NULL || xpc_get_type(subnets) != XPC_TYPE_DICTIONARY ||
	    (address->sa_family != AF_INET && address->sa_family != AF_INET6))
		return false;
	bool v4 = address->sa_family == AF_INET;
	size_t length = v4 ? 4 : 16;
	const uint8_t *ours = (const uint8_t *)address + (v4 ? 4 : 8);
	xpc_object_t family = member(subnets, v4 ? "ipv4-subnets" : "ipv6-subnets", XPC_TYPE_DICTIONARY);
	xpc_object_t addresses = member(family, "subnet-addresses", XPC_TYPE_ARRAY);
	if (addresses == NULL)
		return false;
	xpc_object_t masks = xpc_dictionary_get_value(family, "subnet-masks");
	if (masks != NULL && (xpc_get_type(masks) != XPC_TYPE_ARRAY ||
	    xpc_array_get_count(masks) != xpc_array_get_count(addresses)))
		return false;
	for (size_t i = 0; i < xpc_array_get_count(addresses); i++) {
		const uint8_t *theirs = element(addresses, i, length);
		if (theirs == NULL)
			continue;
		const uint8_t *mask = masks != NULL ? element(masks, i, length) : NULL;
		if (masks != NULL && mask == NULL)
			continue;
		size_t j = 0;
		while (j < length && ((ours[j] ^ theirs[j]) & (mask != NULL ? mask[j] : 0xff)) == 0)
			j++;
		if (j == length)
			return true;
	}
	return false;
}

/* whether the address has to go through the service; *failed: because its own probe did not find the host */
bool
ne_session_service_matches_address_for_interface(const uuid_t id, int type, const struct sockaddr *address,
    const char *interface, const char *host, bool *failed)
{
	bool result = false;

	if (failed != NULL)
		*failed = false;
	if (address == NULL || interface == NULL ||
	    (address->sa_family != AF_INET && address->sa_family != AF_INET6) || type < 1 || type > 2)
		return false;
	os_unfair_lock_lock(&lock);
	xpc_object_t cache = copy_locked();
	if (cache != NULL) {
		xpc_object_t session = session_entry(cache, id, type);
		xpc_object_t domain = domain_entry(session, host, interface);
		bool probe = domain != NULL && xpc_get_type(domain) == XPC_TYPE_DICTIONARY &&
		    xpc_dictionary_get_bool(domain, "service-probe-failed");
		if (!probe)
			probe = ne_session_address_matches_subnets(address,
			    member(member(cache, "redirected-addresses", XPC_TYPE_DICTIONARY), interface, NULL));
		if (probe) {
			result = true;
			if (failed != NULL)
				*failed = true;
		} else if (type == 1)
			result = ne_session_address_matches_subnets(address, member(session, "included-routes", NULL)) &&
			    !ne_session_address_matches_subnets(address, member(session, "excluded-routes", NULL));
		xpc_release(cache);
	}
	os_unfair_lock_unlock(&lock);
	return result;
}

/* without an interface nothing is known */
bool
ne_session_service_matches_address(const uuid_t id, int type, const struct sockaddr *address, const char *host,
    bool *failed)
{
	if (failed != NULL)
		*failed = false;
	return false;
}

uint32_t
ne_session_service_get_dns_service_id(const uuid_t id, int type, const char *host)
{
	return 0;
}

uint32_t
ne_session_service_get_dns_service_id_for_interface(const uuid_t id, int type, const char *host,
    const char *interface)
{
	uint32_t result = 0;

	if (interface == NULL || type != 1)
		return 0;
	os_unfair_lock_lock(&lock);
	xpc_object_t cache = copy_locked();
	if (cache != NULL) {
		xpc_object_t domain = domain_entry(session_entry(cache, id, 1), host, interface);
		if (domain != NULL && xpc_get_type(domain) == XPC_TYPE_DICTIONARY)
			result = (uint32_t)xpc_dictionary_get_int64(domain, "service-dns-service");
		xpc_release(cache);
	}
	os_unfair_lock_unlock(&lock);
	return result;
}

xpc_object_t
ne_session_service_copy_cached_match_domains(const uuid_t id, int type)
{
	xpc_object_t result = NULL;

	if (type != 1)
		return NULL;
	os_unfair_lock_lock(&lock);
	xpc_object_t cache = copy_locked();
	if (cache != NULL) {
		result = member(session_entry(cache, id, 1), "match-domains", XPC_TYPE_ARRAY);
		if (result != NULL)
			xpc_retain(result);
		xpc_release(cache);
	}
	os_unfair_lock_unlock(&lock);
	return result;
}
