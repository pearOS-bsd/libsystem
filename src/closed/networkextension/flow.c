/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Flow divert tokens: what a client puts on a socket (SO_FLOW_DIVERT_TOKEN) so that the flow goes to a VPN.
 * A run of records: a byte of type, four of length (network order), the value.  nesessionmanager makes them; a
 * proxy that already has the key makes its own, signed with it.
 */
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <uuid/uuid.h>
#include "ne.h"

#define SO_FLOW_DIVERT_TOKEN	0x1106

enum {
	TOKEN_CONTROL_UNIT = 0x0a,
	TOKEN_HMAC = 0x12,
	TOKEN_LOG_LEVEL = 0x14,
	TOKEN_HOST = 0x15,
	TOKEN_ADDRESS = 0x16,
	TOKEN_PORT = 0x17,
	TOKEN_SIGNING_IDENTIFIER = 0x19,
	TOKEN_AGGREGATE_UNIT = 0x1a,
	TOKEN_MULTIPATH = 0x1d,
	TOKEN_APP_DATA = 0x1f,
};

extern void CCHmac(uint32_t, const void *, size_t, const void *, size_t, void *);
extern bool nelog_is_debug_logging_enabled(void);
#define HMAC_SHA1	0

static uint8_t *
add(uint8_t *p, uint8_t type, const void *value, uint32_t length)
{
	uint32_t big = htonl(length);

	*p++ = type;
	memcpy(p, &big, 4);
	memcpy(p + 4, value, length);
	return p + 4 + length;
}

/* a host name or an address that is not all zeroes, and a port */
static bool
valid(xpc_object_t properties)
{
	size_t length = 0;
	const char *host = xpc_dictionary_get_string(properties, "flow-host-name");
	const struct sockaddr *a = xpc_dictionary_get_data(properties, "flow-host-address", &length);
	int64_t port = xpc_dictionary_get_int64(properties, "flow-host-port");

	if (host != NULL && host[0] == '\0')
		return false;
	if (a == NULL)
		return host != NULL && port != 0;
	if ((a->sa_family != AF_INET && a->sa_family != AF_INET6) ||
	    a->sa_len <= (a->sa_family == AF_INET ? 15 : 27) || length < a->sa_len)
		return false;
	static const uint8_t zero[16];
	bool v4 = a->sa_family == AF_INET;
	if (memcmp((const uint8_t *)a + (v4 ? 4 : 8), zero, v4 ? 4 : 16) == 0)
		return false;
	return port != 0;
}

xpc_object_t
ne_session_policy_copy_flow_divert_token_with_key(uint32_t control_unit, xpc_object_t properties,
    const char *signing_identifier, xpc_object_t key)
{
	size_t address_length = 0, app_length = 0;
	const char *host = xpc_dictionary_get_string(properties, "flow-host-name");
	const uint8_t *address = xpc_dictionary_get_data(properties, "flow-host-address", &address_length);
	uint32_t port = (uint32_t)xpc_dictionary_get_int64(properties, "flow-host-port");
	bool multipath = xpc_dictionary_get_bool(properties, "flow-multipath-requested");
	const void *app = xpc_dictionary_get_data(properties, "app-data", &app_length);
	uint32_t aggregate = (uint32_t)xpc_dictionary_get_uint64(properties, "aggregate_unit");

	if (!valid(properties))
		return NULL;
	size_t size = 4 * 9;
	if (host != NULL)
		size += 5 + strlen(host);
	if (address != NULL && address[0] != 0)
		size += 5 + address[0];
	if (signing_identifier != NULL)
		size += 5 + strlen(signing_identifier);
	if (app != NULL && app_length != 0)
		size += 5 + app_length;
	if (aggregate != 0)
		size += 9;
	if (key != NULL)
		size += 5 + 20;
	uint8_t *token = malloc(size), *p = token;
	if (token == NULL)
		return NULL;

	uint32_t big = htonl(control_unit);
	uint32_t level = nelog_is_debug_logging_enabled() ? 7 : 5;
	uint32_t mptcp = multipath ? 4 : 0;
	if (host != NULL)
		p = add(p, TOKEN_HOST, host, strlen(host));
	if (address != NULL && address[0] != 0)
		p = add(p, TOKEN_ADDRESS, address, address[0]);
	p = add(p, TOKEN_PORT, &port, 4);
	p = add(p, TOKEN_CONTROL_UNIT, &big, 4);
	p = add(p, TOKEN_LOG_LEVEL, &level, 4);
	p = add(p, TOKEN_MULTIPATH, &mptcp, 4);
	if (signing_identifier != NULL)
		p = add(p, TOKEN_SIGNING_IDENTIFIER, signing_identifier, strlen(signing_identifier));
	if (app != NULL && app_length != 0)
		p = add(p, TOKEN_APP_DATA, app, app_length);
	if (aggregate != 0) {
		uint32_t unit = htonl(aggregate);
		p = add(p, TOKEN_AGGREGATE_UNIT, &unit, 4);
	}
	if (key != NULL) {
		uint8_t mac[20];
		CCHmac(HMAC_SHA1, xpc_data_get_bytes_ptr(key), xpc_data_get_length(key), token, p - token, mac);
		p = add(p, TOKEN_HMAC, mac, sizeof(mac));
	}
	xpc_object_t result = xpc_data_create(token, p - token);
	free(token);
	return result;
}

/* ask nesessionmanager through an app VPN session of the configuration, and wait */
static xpc_object_t
token_from_manager(const uuid_t id, uint32_t control_unit, xpc_object_t properties, const char *signing_identifier)
{
	static dispatch_once_t once;
	static dispatch_queue_t queue;
	__block xpc_object_t result = NULL;

	dispatch_once(&once, ^{
		queue = dispatch_queue_create("flow divert token queue",
		    dispatch_queue_attr_make_with_autorelease_frequency(NULL, DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM));
	});
	ne_session_t c = ne_session_create(id, 2);
	if (c == NULL)
		return NULL;
	/* the first user of the session watches it, and lets it go when it is down */
	if (ne_session_only_handle(c)) {
		ne_session_retain(c);
		ne_session_set_event_handler(c, queue, ^(int event, void *data) {
			if (event == 1)
				ne_session_get_status(c, queue, ^(int status) {
					if (status <= 1)
						ne_session_cancel(c);
				});
			else if (event == 2)
				ne_session_release(c);
		});
	}
	xpc_object_t options = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(options, "SessionFlowDivertTokenControlUnit", control_unit);
	if (properties != NULL)
		xpc_dictionary_set_value(options, "SessionFlowDivertTokenProperties", properties);
	xpc_dictionary_set_string(options, "SessionFlowDivertTokenSigningIdentifier", signing_identifier);
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	ne_session_get_info_with_parameters(c, 4, options, false, queue, ^(xpc_object_t info) {
		if (info != NULL && xpc_get_type(info) == XPC_TYPE_DICTIONARY) {
			xpc_object_t v = xpc_dictionary_get_value(info, "SessionFlowDivertTokenKey");
			if (v != NULL && xpc_get_type(v) == XPC_TYPE_DATA)
				result = xpc_retain(v);
		}
		dispatch_semaphore_signal(done);
		ne_session_release(c);
	});
	xpc_release(options);
	dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
	dispatch_release(done);
	return result;
}

xpc_object_t
ne_session_policy_copy_flow_divert_token(const uuid_t id, uint32_t control_unit, xpc_object_t properties,
    const char *signing_identifier)
{
	if (signing_identifier == NULL || uuid_is_null(id))	/* nobody to ask */
		return ne_session_policy_copy_flow_divert_token_with_key(control_unit, properties, NULL, NULL);
	if (!valid(properties))
		return NULL;
	return token_from_manager(id, control_unit, properties, signing_identifier);
}

/* the application's own data in a token */
static xpc_object_t
app_data(const uint8_t *token, size_t size)
{
	while (size >= 5) {
		uint32_t length;
		memcpy(&length, token + 1, 4);
		length = ntohl(length);
		if (length > size - 5)
			break;
		if (token[0] == TOKEN_APP_DATA)
			return xpc_data_create(length != 0 ? token + 5 : NULL, length);
		token += 5 + length;
		size -= 5 + length;
	}
	return NULL;
}

xpc_object_t
ne_session_copy_app_data_from_flow_divert_token(xpc_object_t token)
{
	return app_data(xpc_data_get_bytes_ptr(token), xpc_data_get_length(token));
}

xpc_object_t
ne_session_copy_app_data_from_flow_divert_socket(int fd)
{
	socklen_t size = 0;
	xpc_object_t result = NULL;

	getsockopt(fd, SOL_SOCKET, SO_FLOW_DIVERT_TOKEN, NULL, &size);
	if (size == 0)
		return NULL;
	uint8_t *token = malloc(size);
	if (token != NULL && getsockopt(fd, SOL_SOCKET, SO_FLOW_DIVERT_TOKEN, token, &size) == 0)
		result = app_data(token, size);
	free(token);
	return result;
}
