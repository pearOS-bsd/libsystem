/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The requests to nehelper (com.apple.nehelper), from the library of macOS 26.7.2: a dictionary whose
 * "delegate-class-id" picks the part of nehelper that answers, on one connection per class; the answer has
 * "result-code" and "result-data".
 */
#include <sys/socket.h>
#include <Block.h>
#include <errno.h>
#include <os/lock.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "ne.h"

enum {
	CLASS_CACHE = 1, CLASS_SETTINGS = 2, CLASS_SOCKET = 4, CLASS_INTERFACE = 5, CLASS_CONFIGURATION = 6,
	CLASS_APP_INFO = 8, CLASS_WIFI = 10, CLASS_TRACKER = 13, CLASS_RELAY = 14, CLASSES = 15
};

dispatch_queue_t
nehelper_queue(void)
{
	static dispatch_once_t once;
	static dispatch_queue_t queue;

	dispatch_once(&once, ^{
		queue = dispatch_queue_create("ne_session queue",
		    dispatch_queue_attr_make_with_autorelease_frequency(NULL, DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM));
	});
	return queue;
}

xpc_connection_t
nehelper_copy_connection_for_delegate_class(uint64_t class)
{
	static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
	static xpc_connection_t connections[CLASSES];

	nehelper_queue();
	if (class >= CLASSES)
		return NULL;
	os_unfair_lock_lock(&lock);
	xpc_connection_t c = connections[class];
	if (c == NULL && (c = xpc_connection_create_mach_service("com.apple.nehelper", nehelper_queue(),
	    XPC_CONNECTION_MACH_SERVICE_PRIVILEGED)) != NULL) {
		connections[class] = c;
		xpc_connection_set_event_handler(c, ^(xpc_object_t event) {
			if (event != (xpc_object_t)XPC_ERROR_CONNECTION_INVALID)
				return;
			os_unfair_lock_lock(&lock);
			if (connections[class] == c) {
				xpc_release(c);
				connections[class] = NULL;
			}
			os_unfair_lock_unlock(&lock);
		});
		xpc_connection_resume(c);
	}
	if (c != NULL)
		xpc_retain(c);
	os_unfair_lock_unlock(&lock);
	return c;
}

/* the answer as it came, errors of the connection included */
xpc_object_t
NEHelperCopyResponse(xpc_object_t request)
{
	if (request == NULL || xpc_get_type(request) != XPC_TYPE_DICTIONARY)
		return NULL;
	uint64_t class = xpc_dictionary_get_uint64(request, "delegate-class-id");
	if (class >= CLASSES)
		return NULL;
	xpc_connection_t c = nehelper_copy_connection_for_delegate_class(class);
	if (c == NULL)
		return NULL;
	xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, request);
	xpc_release(c);
	return reply;
}

/* the answer only if it is a dictionary */
static xpc_object_t
response(xpc_object_t request)
{
	xpc_object_t reply = NEHelperCopyResponse(request);

	if (reply != NULL && xpc_get_type(reply) != XPC_TYPE_DICTIONARY) {
		xpc_release(reply);
		return NULL;
	}
	return reply;
}

void
NEHelperSendRequest(xpc_object_t request, dispatch_queue_t queue, void (^handler)(bool, int64_t, xpc_object_t))
{
	if (request == NULL || queue == NULL || handler == NULL)
		return;
	uint32_t class = (uint32_t)xpc_dictionary_get_uint64(request, "delegate-class-id");
	if (class == 0 || class > CLASSES) {
		handler(false, EINVAL, NULL);
		return;
	}
	void (^copy)(bool, int64_t, xpc_object_t) = Block_copy(handler);
	xpc_connection_t c = nehelper_copy_connection_for_delegate_class(class);
	if (c == NULL) {
		dispatch_async(queue, ^{
			copy(false, 5, NULL);
			Block_release(copy);
		});
		return;
	}
	xpc_connection_send_message_with_reply(c, request, queue, ^(xpc_object_t reply) {
		if (reply != NULL && xpc_get_type(reply) == XPC_TYPE_DICTIONARY)
			copy(true, xpc_dictionary_get_int64(reply, "result-code"),
			    xpc_dictionary_get_value(reply, "result-data"));
		else
			copy(false, 5, NULL);
		Block_release(copy);
	});
	xpc_release(c);
}

static xpc_object_t
request(uint64_t class)
{
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(r, "delegate-class-id", class);
	return r;
}

static xpc_object_t
command(uint64_t class, const char *key, uint64_t value)
{
	xpc_object_t r = request(class);
	xpc_dictionary_set_uint64(r, key, value);
	return r;
}

static xpc_object_t
configuration(int64_t operation)
{
	xpc_object_t r = request(CLASS_CONFIGURATION);
	xpc_dictionary_set_int64(r, "config-operation", operation);
	return r;
}

/* sends and releases a request; the answer's result code, or EINVAL when there is no answer */
static int
result_of(xpc_object_t r)
{
	int result = EINVAL;
	xpc_object_t reply = response(r);

	if (reply != NULL) {
		result = (int)xpc_dictionary_get_int64(reply, "result-code");
		xpc_release(reply);
	}
	xpc_release(r);
	return result;
}

/* sends and releases a request; a copy of "result-data" if it has the wanted type */
static xpc_object_t
data_of(xpc_object_t r, xpc_type_t type)
{
	xpc_object_t copy = NULL, reply = response(r);

	if (reply != NULL) {
		xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
		if (data != NULL && xpc_get_type(data) == type)
			copy = xpc_copy(data);
		xpc_release(reply);
	}
	xpc_release(r);
	return copy;
}

static void
post(xpc_object_t r)
{
	xpc_object_t reply = response(r);
	if (reply != NULL)
		xpc_release(reply);
	xpc_release(r);
}

void
NEHelperInit(void)
{
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_bool(r, "init-command", true);
	post(r);
}

/* ---- the caches (delegate class 1) ---- */

int
NEHelperCacheSetRoutes(const char *service, xpc_object_t routes)
{
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 2);
	xpc_dictionary_set_string(r, "cache-service", service);
	xpc_dictionary_set_value(r, "cache-routes", routes);
	return result_of(r);
}

int
NEHelperCacheSetDomainDictionaries(const char *service, const char *interface, xpc_object_t dictionaries)
{
	if (interface == NULL)
		return EINVAL;
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 4);
	xpc_dictionary_set_string(r, "cache-service", service);
	xpc_dictionary_set_value(r, "cache-domain-dictionaries", dictionaries);
	xpc_dictionary_set_string(r, "cache-interface-name", interface);
	return result_of(r);
}

int
NEHelperCacheAddRedirectedAddress(const char *interface, const struct sockaddr *address)
{
	if (interface == NULL)
		return EINVAL;
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 5);
	xpc_dictionary_set_data(r, "cache-redirected-address", address, address->sa_len);
	xpc_dictionary_set_string(r, "cache-interface-name", interface);
	return result_of(r);
}

int
NEHelperCacheClearRedirectedAddresses(const char *interface)
{
	if (interface == NULL)
		return EINVAL;
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 7);
	xpc_dictionary_set_string(r, "cache-interface-name", interface);
	return result_of(r);
}

void
NEHelperCacheClearUUIDs(void)
{
	post(command(CLASS_CACHE, "cache-command", 8));
}

void
NEHelperCacheClearUUIDsForBundleID(const char *bundle)
{
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 8);
	xpc_dictionary_set_string(r, "cache-app-bundle-id", bundle);
	post(r);
}

int
NEHelperCacheSetMatchDomains(const char *service, xpc_object_t domains)
{
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 9);
	xpc_dictionary_set_string(r, "cache-service", service);
	xpc_dictionary_set_value(r, "cache-match-domains", domains);
	return result_of(r);
}

void
NEHelperCachePopulateUUIDsForConfiguration(const uuid_t configuration_id, uid_t user)
{
	xpc_object_t r = command(CLASS_CACHE, "cache-command", 10);
	xpc_dictionary_set_uuid(r, "config-identifier", configuration_id);
	xpc_dictionary_set_int64(r, "cache-user-uid", user);
	post(r);
}

/* ---- settings (class 2) ---- */

static xpc_object_t
setting(const char *name, int64_t type)
{
	xpc_object_t r = request(CLASS_SETTINGS);
	xpc_dictionary_set_string(r, "setting-name", name);
	xpc_dictionary_set_int64(r, "setting-type", type);
	return r;
}

int
NEHelperSettingsSetBool(const char *name, bool value)
{
	xpc_object_t r = setting(name, 1);
	xpc_dictionary_set_bool(r, "setting-value", value);
	return result_of(r);
}

int
NEHelperSettingsSetNumber(const char *name, int64_t value)
{
	xpc_object_t r = setting(name, 2);
	xpc_dictionary_set_int64(r, "setting-value", value);
	return result_of(r);
}

int
NEHelperSettingsSetArray(const char *name, xpc_object_t value)
{
	if (name == NULL || name[0] == 0 || (value != NULL && xpc_get_type(value) != XPC_TYPE_ARRAY))
		return EINVAL;
	xpc_object_t r = setting(name, 3);
	xpc_dictionary_set_value(r, "setting-value", value);
	return result_of(r);
}

int
NEHelperSettingsRemove(const char *name)
{
	if (name == NULL || name[0] == 0)
		return EINVAL;
	return result_of(setting(name, 4));
}

/* ---- descriptors (class 4) ---- */

/* sends and releases a request; the descriptor of the answer, or -1 */
static int
descriptor_of(xpc_object_t r, int *error)
{
	int fd = -1;
	xpc_object_t reply = response(r);

	if (reply != NULL) {
		int code = (int)xpc_dictionary_get_int64(reply, "result-code");
		if (code == 0)
			fd = xpc_dictionary_dup_fd(reply, "result-data");
		if (error != NULL)
			*error = code;
		xpc_release(reply);
	}
	xpc_release(r);
	return fd;
}

int
NEHelperGetPFKeySocket(void)
{
	return descriptor_of(command(CLASS_SOCKET, "socket-type", 1), NULL);
}

int
NEHelperGetIKESocketWithResult(const struct sockaddr *local, const struct sockaddr *remote, const char *interface,
    pid_t effective, int *error)
{
	if (local == NULL || remote == NULL) {
		if (error != NULL)
			*error = EINVAL;
		return -1;
	}
	xpc_object_t r = command(CLASS_SOCKET, "socket-type", 2);
	xpc_dictionary_set_data(r, "socket-localaddr", local, local->sa_len);
	xpc_dictionary_set_data(r, "socket-remoteaddr", remote, remote->sa_len);
	if (effective != 0)
		xpc_dictionary_set_uint64(r, "socket-effective-pid", (uint64_t)(int64_t)effective);
	if (interface != NULL)
		xpc_dictionary_set_string(r, "socket-interface", interface);
	return descriptor_of(r, error);
}

int
NEHelperGetIKESocket(const struct sockaddr *local, const struct sockaddr *remote, const char *interface,
    pid_t effective)
{
	return NEHelperGetIKESocketWithResult(local, remote, interface, effective, NULL);
}

/* the control socket comes as a descriptor object, which is duplicated */
static int
control_socket(const char *name, xpc_object_t options)
{
	int fd = -1;
	xpc_object_t r = command(CLASS_SOCKET, "socket-type", 3);
	xpc_dictionary_set_string(r, "socket-control-name", name);
	if (options != NULL)
		xpc_dictionary_set_value(r, "socket-options", options);
	xpc_object_t reply = response(r);
	if (reply != NULL) {
		if (xpc_dictionary_get_int64(reply, "result-code") == 0) {
			xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
			if (data != NULL && xpc_get_type(data) == XPC_TYPE_FD)
				fd = xpc_fd_dup(data);
		}
		xpc_release(reply);
	}
	xpc_release(r);
	return fd;
}

int
NEHelperGetKernelControlSocket(const char *name)
{
	return name == NULL ? -1 : control_socket(name, NULL);
}

int
NEHelperGetKernelControlSocketExtended(const char *name, xpc_object_t options)
{
	return name == NULL ? -1 : control_socket(name, options);
}

int
NEHelperGetNECPSessionFD(void)
{
	/* asked again while no dictionary comes back */
	xpc_object_t r = command(CLASS_SOCKET, "socket-type", 4), reply = NULL;
	int fd = -1;
	for (int i = 0; i < 5 && (reply = response(r)) == NULL; i++)
		;
	if (reply != NULL) {
		if (xpc_dictionary_get_int64(reply, "result-code") == 0)
			fd = xpc_dictionary_dup_fd(reply, "result-data");
		xpc_release(reply);
	}
	xpc_release(r);
	return fd;
}

int
NEHelperGetRawSocket(int domain, int protocol)
{
	xpc_object_t r = command(CLASS_SOCKET, "socket-type", 5);
	xpc_dictionary_set_uint64(r, "socket-domain", domain);
	xpc_dictionary_set_uint64(r, "socket-protocol", protocol);
	return descriptor_of(r, NULL);
}

/* ---- interfaces (class 5) ---- */

static xpc_object_t
interface_command(uint64_t c, const char *name)
{
	xpc_object_t r = command(CLASS_INTERFACE, "interface-command", c);
	xpc_dictionary_set_string(r, "interface-name", name);
	return r;
}

xpc_object_t
NEHelperInterfaceCreate(const char *name, uint64_t type, uint64_t functional_type)
{
	xpc_object_t copy = NULL;

	if (name == NULL)
		return NULL;
	xpc_object_t r = interface_command(1, name);
	xpc_dictionary_set_uint64(r, "interface-type", type);
	xpc_dictionary_set_uint64(r, "interface-ftype", functional_type);
	xpc_object_t reply = response(r);
	if (reply != NULL) {
		if (xpc_dictionary_get_int64(reply, "result-code") == 0) {
			xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
			if (data != NULL)
				copy = xpc_copy(data);
		}
		xpc_release(reply);
	}
	xpc_release(r);
	return copy;
}

int
NEHelperInterfaceSetAddressInternal(const char *name, const struct sockaddr *address,
    const struct sockaddr *netmask, const void *lifetime)
{
	if (name == NULL || address == NULL)
		return EINVAL;
	xpc_object_t r = interface_command(2, name);
	xpc_dictionary_set_data(r, "interface-address", address, address->sa_len);
	if (netmask != NULL)
		xpc_dictionary_set_data(r, "interface-netmask", netmask, netmask->sa_len);
	if (lifetime != NULL)
		xpc_dictionary_set_data(r, "interface-lifetime", lifetime, 0x18);	/* struct in6_addrlifetime */
	return result_of(r);
}

int
NEHelperInterfaceSetAddressWithLifetime(const char *name, const struct sockaddr *address,
    const struct sockaddr *netmask, const void *lifetime)
{
	return NEHelperInterfaceSetAddressInternal(name, address, netmask, lifetime);
}

int
NEHelperInterfaceSetAddress(const char *name, const struct sockaddr *address, const struct sockaddr *netmask)
{
	return NEHelperInterfaceSetAddressInternal(name, address, netmask, NULL);
}

int
NEHelperInterfaceSetMTU(const char *name, int mtu)
{
	if (name == NULL)
		return EINVAL;
	xpc_object_t r = interface_command(3, name);
	xpc_dictionary_set_uint64(r, "interface-mtu", mtu);
	return result_of(r);
}

int
NEHelperInterfaceSetOption(int fd, int option, const void *data, size_t length)
{
	if (fd < 0)
		return EINVAL;
	xpc_object_t r = command(CLASS_INTERFACE, "interface-command", 4);
	xpc_dictionary_set_fd(r, "interface-socket", fd);
	xpc_dictionary_set_uint64(r, "interface-option", option);
	if (length != 0 && data != NULL)
		xpc_dictionary_set_data(r, "interface-option-data", data, length);
	return result_of(r);
}

int
NEHelperInterfaceRemoveAddress(const char *name, const struct sockaddr *address)
{
	if (name == NULL || address == NULL)
		return EINVAL;
	xpc_object_t r = interface_command(5, name);
	xpc_dictionary_set_data(r, "interface-address", address, address->sa_len);
	return result_of(r);
}

int
NEHelperInterfaceSetDelegate(const char *name, uint64_t type, const char *delegate)
{
	if (name == NULL || delegate == NULL)
		return EINVAL;
	xpc_object_t r = interface_command(6, name);
	xpc_dictionary_set_uint64(r, "interface-type", type);
	xpc_dictionary_set_string(r, "interface-delegate-name", delegate);
	return result_of(r);
}

int
NEHelperInterfaceDestroy(const char *name)
{
	return name == NULL ? EINVAL : result_of(interface_command(7, name));
}

int
NEHelperInterfaceSetDescription(const char *name, uint64_t type, const char *description)
{
	if (name == NULL || description == NULL)
		return EINVAL;
	xpc_object_t r = interface_command(8, name);
	xpc_dictionary_set_uint64(r, "interface-type", type);
	xpc_dictionary_set_string(r, "interface-description", description);
	return result_of(r);
}

/* ---- configurations (class 6) ---- */

xpc_object_t
NEHelperCopyAggregatePathRules(void)
{
	return data_of(configuration(6), XPC_TYPE_DATA);
}

/* only these applications of the system have per-application domains */
xpc_object_t
NEHelperCopyPerAppDomains(const char *bundle, bool one_per_configuration)
{
	static const char *const apps[] = { "com.apple.Safari", "com.apple.webapp", "com.apple.mail",
	    "com.apple.AddressBook", "com.apple.iCal", "com.apple.datausage.dataaccess.activesync",
	    "com.apple.Notes", "com.apple.reminders" };
	size_t i;

	if (bundle == NULL)
		return NULL;
	for (i = 0; i < sizeof(apps) / sizeof(apps[0]) && strcmp(bundle, apps[i]) != 0; i++)
		;
	if (i == sizeof(apps) / sizeof(apps[0]))
		return NULL;
	xpc_object_t r = configuration(11);
	xpc_dictionary_set_bool(r, "one-per-configuration", one_per_configuration);
	xpc_dictionary_set_string(r, "bundle-id", bundle);
	return data_of(r, XPC_TYPE_ARRAY);
}

xpc_object_t
NEHelperHandleConfigurationsChangedBySC(xpc_object_t identifiers)
{
	xpc_object_t r = configuration(13);
	if (identifiers != NULL && xpc_get_type(identifiers) == XPC_TYPE_ARRAY && xpc_array_get_count(identifiers) != 0)
		xpc_dictionary_set_value(r, "config-ids", identifiers);
	return data_of(r, XPC_TYPE_ARRAY);
}

/* true when nehelper answers with result code 0 */
static bool
answered(xpc_object_t r)
{
	xpc_object_t reply = response(r);
	bool ok = false;

	if (reply != NULL) {
		ok = xpc_dictionary_get_int64(reply, "result-code") == 0;
		xpc_release(reply);
	}
	xpc_release(r);
	return ok;
}

bool
NEHelperVPNSetEnabled(const uuid_t identifier, bool enabled)
{
	xpc_object_t r = configuration(14);
	xpc_dictionary_set_uuid(r, "config-identifier", identifier);
	xpc_dictionary_set_bool(r, "enabled", enabled);
	return answered(r);
}

bool
NEHelperVPNConfigurationExists(const char *bundle, bool enable_required)
{
	if (bundle == NULL)
		return false;
	xpc_object_t r = configuration(15);
	xpc_dictionary_set_string(r, "app-bundle-id", bundle);
	xpc_dictionary_set_bool(r, "enable-required", enable_required);
	return answered(r);
}

/* ---- application information, Wi-Fi, trackers ---- */

static xpc_object_t
data_on_success(xpc_object_t r)
{
	xpc_object_t copy = NULL, reply = response(r);

	if (reply != NULL) {
		if (xpc_dictionary_get_int64(reply, "result-code") == 0) {
			xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
			if (data != NULL)
				copy = xpc_copy(data);
		}
		xpc_release(reply);
	}
	xpc_release(r);
	return copy;
}

xpc_object_t
NEHelperCopyAppInfo(pid_t pid, const char *identifier)
{
	xpc_object_t r = command(CLASS_APP_INFO, "pid", pid);
	if (identifier != NULL)
		xpc_dictionary_set_string(r, "app-identifier", identifier);
	return data_on_success(r);
}

xpc_object_t
NEHelperCopyCurrentNetworkInfo(const char *interface)
{
	xpc_object_t r = request(CLASS_WIFI);
	if (interface != NULL)
		xpc_dictionary_set_string(r, "interface-name", interface);
	xpc_dictionary_set_bool(r, "LegacyAPI", true);
	return data_on_success(r);
}

bool
NEHelperCopyCurrentNetworkAsync(dispatch_queue_t queue, void (^handler)(bool, int64_t, xpc_object_t))
{
	xpc_object_t r = request(CLASS_WIFI);
	xpc_dictionary_set_bool(r, "security-type-requested", true);
	NEHelperSendRequest(r, queue, handler);
	xpc_release(r);
	return true;
}

xpc_object_t
NEHelperGetAppTrackerDomains(const char *identifier)
{
	xpc_object_t copy = NULL;

	if (identifier == NULL)
		return NULL;
	xpc_object_t r = command(CLASS_TRACKER, "app-tracker-check", 1);
	xpc_dictionary_set_string(r, "app-tracker-signing-identifier", identifier);
	xpc_object_t reply = response(r);
	if (reply != NULL) {
		xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
		if (data != NULL && xpc_get_type(data) == XPC_TYPE_DICTIONARY) {
			xpc_object_t domains = xpc_dictionary_get_value(data, "app-tracker-domains");
			if (domains != NULL && xpc_get_type(domains) == XPC_TYPE_ARRAY)
				copy = xpc_copy(domains);
		}
		xpc_release(reply);
	}
	xpc_release(r);
	return copy;
}

/* ---- relays (class 14) ---- */

pid_t
NEHelperGetPid(void)
{
	xpc_connection_t c = nehelper_copy_connection_for_delegate_class(CLASS_RELAY);
	xpc_object_t r = command(CLASS_RELAY, "relay-command", 3);
	xpc_object_t reply = response(r);
	pid_t pid = c != NULL ? xpc_connection_get_pid(c) : 0;

	xpc_release(r);
	if (reply != NULL)
		xpc_release(reply);
	if (c != NULL)
		xpc_release(c);
	return pid;
}

/* a retained value of the dictionary "result-data" */
static xpc_object_t
relay_value(xpc_object_t r, const char *key)
{
	xpc_object_t value = NULL, reply = response(r);

	if (reply != NULL) {
		xpc_object_t data = xpc_dictionary_get_value(reply, "result-data");
		if (data != NULL && xpc_get_type(data) == XPC_TYPE_DICTIONARY &&
		    (value = xpc_dictionary_get_value(data, key)) != NULL)
			xpc_retain(value);
		xpc_release(reply);
	}
	xpc_release(r);
	return value;
}

static xpc_object_t
relay_request(uint64_t c, const uuid_t identifier, const void *reference, size_t length)
{
	xpc_object_t r = command(CLASS_RELAY, "relay-command", c);
	xpc_dictionary_set_data(r, "relay-persistent-reference", reference, length);
	xpc_dictionary_set_uuid(r, "relay-config-id", identifier);
	return r;
}

xpc_object_t
NEHelperCopyXPCEndpointForIdentityProxyExtended(const uuid_t identifier, const void *reference, size_t length,
    const char *domain, xpc_object_t options)
{
	if (uuid_is_null(identifier) || length == 0 || reference == NULL)
		return NULL;
	xpc_object_t r = relay_request(1, identifier, reference, length);
	if (domain != NULL && domain[0] != 0)
		xpc_dictionary_set_string(r, "relay-identity-domain", domain);
	if (options != NULL)
		xpc_dictionary_set_value(r, "relay-options", options);
	return relay_value(r, "relay-identity-xpc-endpoint");
}

xpc_object_t
NEHelperCopyXPCEndpointForIdentityProxy(const uuid_t identifier, const void *reference, size_t length)
{
	return NEHelperCopyXPCEndpointForIdentityProxyExtended(identifier, reference, length, NULL, NULL);
}

xpc_object_t
NEHelperCopyDataForCertificate(const uuid_t identifier, const void *reference, size_t length)
{
	if (uuid_is_null(identifier) || length == 0 || reference == NULL)
		return NULL;
	return relay_value(relay_request(2, identifier, reference, length), "relay-certificate-data");
}
