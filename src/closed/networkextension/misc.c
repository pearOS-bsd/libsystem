/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * What libsystem_networkextension answers without asking a daemon: the configuration state nehelper and
 * nesessionmanager publish with notify(3), names, and the data of network agents.
 */
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <netinet/in.h>
#include <Block.h>
#include <fcntl.h>
#include <notify.h>
#include <os/lock.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "ne.h"

extern void *os_log_create(const char *, const char *);
extern bool os_variant_has_internal_diagnostics(const char *);
extern bool os_log_type_enabled(void *, uint8_t);

/* a notification's 64-bit state, read again only after it was posted */
uint64_t
ne_notify_state(struct ne_notify *n, const char *name)
{
	int changed = 0;

	if (n->token < 0 && (notify_register_check(name, &n->token) != 0 || n->token < 0)) {
		n->token = -1;
		return n->state;
	}
	if (notify_check(n->token, &changed) != 0 || (changed && notify_get_state(n->token, &n->state) != 0)) {
		notify_cancel(n->token);
		n->token = -1;
		n->state = 0;
	}
	return n->state;
}

#define CONFIG_CHANGED	"com.apple.neconfigurationchanged"

static uint64_t
config_state(void)
{
	static struct ne_notify n = NE_NOTIFY;
	return ne_notify_state(&n, CONFIG_CHANGED);
}

#define CONFIGS(name, bit)	bool ne_session_##name(void) { return (config_state() >> (bit)) & 1; }
CONFIGS(on_demand_configs_present, 63)
CONFIGS(app_vpn_configs_present, 62)
CONFIGS(always_on_vpn_configs_present, 61)
CONFIGS(content_filter_configs_present, 60)
CONFIGS(dns_proxy_configs_present, 59)
CONFIGS(path_controller_configs_present, 58)
CONFIGS(dns_settings_configs_present, 57)
CONFIGS(local_communication_configs_present, 56)
CONFIGS(vpn_include_all_networks_configs_present, 55)
CONFIGS(vod_evaluate_connection_present, 54)
CONFIGS(relay_configs_present, 53)
CONFIGS(urlfilter_configs_present, 52)
CONFIGS(vpn_configs_present, 51)
CONFIGS(requires_flow_divert, 50)

uint64_t
ne_get_configuration_generation(void)
{
	static struct ne_notify n = NE_NOTIFY;
	return ne_notify_state(&n, CONFIG_CHANGED) & 0x3ffffffffffffULL;
}

#define FLAG(name, notification) \
	bool ne_session_##name(void) \
	{ \
		static struct ne_notify n = NE_NOTIFY; \
		return ne_notify_state(&n, notification) != 0; \
	}
FLAG(should_disable_nexus, "com.apple.networkextension.disable-nexus")
FLAG(disable_restrictions, "com.apple.networkextension.disable-restrictions")
FLAG(fallback_advisory, "com.apple.symptoms.hasAlternateAdvice")
FLAG(applications_have_local_network_entitlements, "com.apple.networkextension.apps-have-local-network-entitlements")

uint64_t
ne_session_fallback_default(void)
{
	static struct ne_notify n = NE_NOTIFY;
	return ne_notify_state(&n, "com.apple.networkextension.fallback-default");
}

bool
ne_session_is_safeboot(void)
{
	int mib[2] = { CTL_KERN, 66 /* KERN_SAFEBOOT */ }, safe = 0;
	size_t size = sizeof(safe);

	return sysctl(mib, 2, &safe, &size, NULL, 0) == 0 && safe != 0;
}

/* before nesessionmanager has published anything: its saved policy says whether it drops everything */
bool
ne_session_always_on_vpn_configs_present_at_boot(void)
{
	struct stat st;
	bool on = false;

	if ((config_state() >> 61) & 1)
		return true;
	if (ne_session_is_safeboot())
		return false;
	int fd = open("/Library/Preferences/com.apple.networkextension.necp.plist", O_RDONLY);
	if (fd == -1)
		return false;
	if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size < 0x2800) {
		void *p = malloc(st.st_size);
		if (p != NULL && read(fd, p, st.st_size) == st.st_size) {
			xpc_object_t d = xpc_create_from_plist(p, st.st_size);
			if (d != NULL) {
				if (xpc_get_type(d) == XPC_TYPE_DICTIONARY)
					on = xpc_dictionary_get_bool(d, "drop_all_feature_always_on_vpn");
				xpc_release(d);
			}
		}
		free(p);
	}
	close(fd);
	return on;
}

bool
ne_session_is_always_on_vpn_enabled(dispatch_queue_t queue, void (^handler)(bool))
{
	static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
	static dispatch_queue_t saved_queue;
	static void (^saved_handler)(bool);
	static int token = -1;
	static bool enabled;

	os_unfair_lock_lock(&lock);
	enabled = ne_session_always_on_vpn_configs_present_at_boot();
	if (queue != saved_queue || handler != saved_handler) {
		if (token != -1) {
			notify_cancel(token);
			token = -1;
		}
		if (saved_queue != NULL) {
			dispatch_release(saved_queue);
			saved_queue = NULL;
		}
		if (saved_handler != NULL) {
			Block_release(saved_handler);
			saved_handler = NULL;
		}
	}
	if (queue != NULL && handler != NULL) {
		dispatch_retain(queue);
		saved_queue = queue;
		saved_handler = Block_copy(handler);
		notify_register_dispatch(CONFIG_CHANGED, &token, saved_queue, ^(int t) {
			bool now = (config_state() >> 61) & 1;
			void (^call)(bool) = NULL;
			os_unfair_lock_lock(&lock);
			if (t == token && enabled != now && saved_handler != NULL) {
				enabled = now;
				call = Block_copy(saved_handler);
			}
			os_unfair_lock_unlock(&lock);
			if (call != NULL) {
				call(now);
				Block_release(call);
			}
		});
	}
	bool r = enabled;
	os_unfair_lock_unlock(&lock);
	return r;
}

/* parts of the library that macOS has only as answers */
bool ne_session_use_as_system_vpn(void) { return true; }
void *ne_session_copy_policy_match(void) { return NULL; }
void *ne_session_policy_match_get_service(void) { return NULL; }
uint64_t ne_session_policy_match_get_service_action(void) { return 0; }
uint64_t ne_session_policy_match_get_service_type(void) { return 0; }
bool ne_tracker_check_is_hostname_blocked(void) { return false; }
void ne_tracker_create_xcode_issue(void) {}
bool ne_tracker_should_save_stacktrace(void) { return false; }
void *ne_tracker_copy_current_stacktrace(void) { return NULL; }
int ne_tracker_check_tcc(void) { return 1; }
int ne_tracker_get_disposition(void) { return 1; }

void *
ne_log_obj(void)
{
	static dispatch_once_t once;
	static void *log;
	dispatch_once(&once, ^{ log = os_log_create("com.apple.networkextension", ""); });
	return log;
}

void *
ne_log_large_obj(void)
{
	static dispatch_once_t once;
	static void *log;
	dispatch_once(&once, ^{ log = os_log_create("com.apple.networkextension", "Large"); });
	return log;
}

bool nelog_is_info_logging_enabled(void) { return os_log_type_enabled(ne_log_obj(), 1); }
bool nelog_is_debug_logging_enabled(void) { return os_log_type_enabled(ne_log_obj(), 2); }

bool
nelog_is_extra_vpn_logging_enabled(void)
{
	return os_variant_has_internal_diagnostics("com.apple.networkextension.extra_vpn_logs");
}

static const char *
name_of(int i, const char *const *names, int count, const char *other)
{
	return i >= 1 && i <= count ? names[i - 1] : other;
}

#define TO_STRING(function, other, ...) \
	const char *function(int i) \
	{ \
		static const char *const names[] = { __VA_ARGS__ }; \
		return name_of(i, names, sizeof(names) / sizeof(names[0]), other); \
	}
#include "names.h"

bool
ne_is_sockaddr_valid(const struct sockaddr *sa, size_t size)
{
	uint8_t min;

	if (sa == NULL || (sa->sa_family != AF_INET && sa->sa_family != AF_INET6))
		return false;
	min = sa->sa_family == AF_INET ? 15 : 27;
	return size >= sa->sa_len && sa->sa_len > min;
}

/* the start of a network agent (struct netagent in xnu's net/network_agent.h) */
struct agent {
	uuid_t uuid;
	char domain[32], type[32], description[128];
	uint32_t flags, data_size;
	uint8_t data[];
};
_Static_assert(offsetof(struct agent, data_size) == 0xd4, "network agent");

/* the data of a "PathController" agent: the configuration's identifier and type, then the advice */
struct advisory {
	uint8_t config[0x28];
	int32_t value[4];
	int32_t interface[4];
	uint8_t flags;
	char first[32], second[32];
} __attribute__((packed));

static const struct advisory *
advisory(const struct agent *a)
{
	if (a == NULL || strcmp(a->domain, "NetworkExtension") != 0 || strcmp(a->type, "PathController") != 0 ||
	    a->data_size != 0x8c)
		return NULL;
	return (const struct advisory *)a->data;
}

bool
ne_session_agent_get_advisory(const struct agent *a, int interface, bool *f0, bool *f1, bool *f2, bool *f3,
    int *value, const char **first, const char **second)
{
	const struct advisory *v = advisory(a);

	for (int i = 0; v != NULL && i < 4; i++) {
		if (v->interface[i] != 0 && v->interface[i] != interface)
			continue;
		if (f0 != NULL)
			*f0 = v->flags & 1;
		if (f1 != NULL)
			*f1 = (v->flags >> 1) & 1;
		if (f2 != NULL)
			*f2 = (v->flags >> 2) & 1;
		if (f3 != NULL)
			*f3 = (v->flags >> 3) & 1;
		if (value != NULL)
			*value = v->value[i];
		if (first != NULL)
			*first = v->first;
		if (second != NULL)
			*second = v->second;
		return true;
	}
	return false;
}

int
ne_session_agent_get_advisory_interface_index(const struct agent *a, int interface, bool *flag)
{
	const struct advisory *v = advisory(a);

	for (int i = 0; v != NULL && i < 4; i++) {
		if (v->interface[i] != 0 && v->interface[i] != interface)
			continue;
		if (flag != NULL)
			*flag = v->flags & 1;
		return v->value[i];
	}
	return 0;
}

bool
ne_session_get_config_id_from_network_agent(const struct agent *a, uuid_t id, uint32_t *type)
{
	if (a == NULL || strcmp(a->domain, "NetworkExtension") != 0 || a->data_size != 0x28)
		return false;
	if (id != NULL)
		uuid_copy(id, a->data);
	if (type != NULL)
		memcpy(type, a->data + 16, sizeof(*type));
	return true;
}
