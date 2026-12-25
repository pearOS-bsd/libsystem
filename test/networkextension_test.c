/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_networkextension through dlsym, so that the same program runs against Apple's and ours:
 *   networkextension_test SECTION LIBRARY        (test/closed.sh networkextension compares the lines)
 */
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

static void *lib;

static void *
sym(const char *name)
{
	void *p = dlsym(lib, name);
	if (p == NULL) {
		printf("missing %s\n", name);
		exit(1);
	}
	return p;
}
#define F(ret, name, ...)	ret (*name)(__VA_ARGS__) = sym("ne_" #name)

static uint64_t
fnv(const void *p, size_t n)
{
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < n; i++)
		h = (h ^ ((const unsigned char *)p)[i]) * 1099511628211ULL;
	return h;
}

static unsigned seed = 1;
static unsigned
rnd(unsigned n)
{
	seed = seed * 1103515245 + 12345;
	return (seed >> 16) % n;
}

xpc_object_t xpc_create_from_plist(const void *, size_t);

static void
random_key(char *k)
{
	static const char *parts[] = { "a", "b", "ab", "com", ".", "apple", "app", "x", "-", "/", "net" };
	int n = 1 + rnd(5);
	k[0] = 0;
	for (int i = 0; i < n; i++)
		strcat(k, parts[rnd(11)]);
}

static void
trie(void)
{
	F(bool, trie_init, void *, size_t, size_t, size_t, int, double, size_t);
	F(uint16_t, trie_insert, void *, const char *, size_t, const void *, size_t, int);
	F(uint16_t, trie_search, void *, const char *, size_t, const char **, size_t *, int, int, int, int *,
	    bool (*)(const char *, size_t));
	F(bool, trie_save_to_file, void *);
	F(bool, trie_init_from_file, void *, int, double *);
	F(void, trie_free, void *);
	F(bool, trie_has_high_ascii, const char *, int);
	uint64_t t[14], u[14];

	printf("high %d %d %d\n", trie_has_high_ascii("abc", 3), trie_has_high_ascii("a\xc3", 2),
	    trie_has_high_ascii("a\xc3", 1));
	/* limits */
	size_t lim[][3] = { { 0, 1, 1 }, { 1, 0, 1 }, { 1, 1, 0 }, { 1, 1, 65536 }, { 6000, 1, 100 }, { 70000, 1, 1 },
	    { 2, 3, 40 } };
	for (int i = 0; i < 7; i++) {
		memset(t, 0x55, sizeof(t));
		bool ok = trie_init(t, lim[i][0], lim[i][1], lim[i][2], -1, 0, 0);
		printf("limit %d %d %llx\n", i, ok, ok ? fnv((char *)t + 0x30, 0x2a) : 0);
		if (ok)
			trie_free(t);
	}
	for (int round = 0; round < 300; round++) {
		int reversed = round & 1, partial = (round >> 1) & 1, file = round % 7 == 0;
		int fd = file ? open("/tmp/ne_trie_test", O_RDWR | O_CREAT | O_TRUNC, 0600) : -1;
		int pre = 2 + rnd(30), leaf = 2 + rnd(30), bytes = 40 + rnd(400), extra = round % 5 == 0 && !file ? 16 : 0;
		if (!trie_init(t, pre, leaf, bytes, fd, 1.5 + round, extra)) {
			printf("init failed\n");
			continue;
		}
		printf("round %d r%d p%d pre %d leaf %d bytes %d\n", round, reversed, partial, pre, leaf, bytes);
		int count = rnd(30);
		for (int i = 0; i < count; i++) {
			char k[64], v[16];
			random_key(k);
			int vl = rnd(4) ? 0 : (int)rnd(10);
			memset(v, 'A' + i % 26, sizeof(v));
			if (rnd(40) == 0)
				k[rnd(strlen(k))] = (char)(rnd(2) ? 0xc3 : 0x11);
			unsigned r = trie_insert(t, k, strlen(k), vl ? v : NULL, vl, reversed);
			printf(" insert %d %x\n", i, r);
		}
		/* the whole table: counters, nodes, maps, bytes */
		uint16_t *c = (uint16_t *)((char *)t + 0x30);
		char *nodes = (char *)t[2];
		size_t n = t[9] + t[10] + t[11];
		printf(" counters %u %u %u %u %u %u %u size %llu %llu %llu %llu\n", c[0], c[1], c[2], c[3], c[4], c[5],
		    c[6], (unsigned long long)t[8], (unsigned long long)t[9], (unsigned long long)t[10],
		    (unsigned long long)t[11]);
		printf(" table %llx nodes %llx\n", fnv(nodes, n), fnv(nodes, t[9]));
		for (int i = 0; i < 40; i++) {
			char k[64] = { 0 };
			random_key(k);
			if (rnd(20) == 0)
				k[rnd(strlen(k))] = (char)0xc3;
			const char *d = NULL;
			size_t dl = 999;
			int high = 0;
			int delim = rnd(2) ? '.' : '/';
			unsigned r = trie_search(t, k, strlen(k), &d, &dl, reversed, partial, delim, &high, NULL);
			printf(" search %s %x %d %zd %llx\n", k, r, high, (ssize_t)dl,
			    d != NULL && dl < 64 ? fnv(d, dl) : 0);
		}
		if (file) {
			printf(" save %d\n", trie_save_to_file(t));
			trie_free(t);
			double stamp = 0;
			bool ok = trie_init_from_file(u, fd, &stamp);
			printf(" load %d %g %llx\n", ok, stamp, ok ? fnv((char *)u + 0x30, 0x40 - 0x30 + 0x20) : 0);
			if (ok) {
				for (int i = 0; i < 10; i++) {
					char k[64];
					random_key(k);
					printf(" search %s %x\n", k, trie_search(u, k, strlen(k), NULL, NULL, reversed,
					    partial, '.', NULL, NULL));
				}
				trie_free(u);
			}
			close(fd);
			unlink("/tmp/ne_trie_test");
		} else {
			printf(" save %d\n", trie_save_to_file(t));
			trie_free(t);
		}
		printf(" freed %llx %llx\n", (unsigned long long)t[1], (unsigned long long)t[5]);
	}
}

static void
simple(void)
{
	static const char *const conf[] = { "on_demand", "app_vpn", "always_on_vpn", "content_filter", "dns_proxy",
	    "path_controller", "dns_settings", "local_communication", "vpn_include_all_networks", "relay", "urlfilter",
	    "vpn" };
	for (size_t i = 0; i < sizeof(conf) / sizeof(conf[0]); i++) {
		char name[80];
		snprintf(name, sizeof(name), "ne_session_%s_configs_present", conf[i]);
		bool (*f)(void) = sym(name);
		printf("%s %d\n", conf[i], f());
	}
	static const char *const flags[] = { "ne_session_requires_flow_divert", "ne_session_vod_evaluate_connection_present",
	    "ne_session_should_disable_nexus", "ne_session_disable_restrictions", "ne_session_fallback_advisory",
	    "ne_session_applications_have_local_network_entitlements", "ne_session_is_safeboot",
	    "ne_session_always_on_vpn_configs_present_at_boot", "ne_session_use_as_system_vpn",
	    "nelog_is_info_logging_enabled", "nelog_is_debug_logging_enabled", "nelog_is_extra_vpn_logging_enabled",
	    "ne_tracker_check_is_hostname_blocked", "ne_tracker_should_save_stacktrace" };
	for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
		bool (*f)(void) = sym(flags[i]);
		printf("%s %d\n", flags[i], f());
	}
	static const char *const numbers[] = { "ne_tracker_check_tcc", "ne_tracker_get_disposition",
	    "ne_session_policy_match_get_service_action", "ne_session_policy_match_get_service",
	    "ne_session_copy_policy_match", "ne_session_policy_match_get_service_type",
	    "ne_tracker_copy_current_stacktrace" };
	for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++) {
		int (*f)(void) = sym(numbers[i]);
		printf("%s %d\n", numbers[i], f());
	}
	F(uint64_t, get_configuration_generation, void);
	F(uint64_t, session_fallback_default, void);
	printf("generation %llu fallback %llu\n", (unsigned long long)get_configuration_generation(),
	    (unsigned long long)session_fallback_default());
	printf("at boot %d\n", ((bool (*)(void *, void *))sym("ne_session_is_always_on_vpn_enabled"))(NULL, NULL));

	static const char *const strings[] = { "ne_session_status_to_string", "ne_session_type_to_string",
	    "ne_session_stop_reason_to_string", "ne_session_info_type_to_string" };
	for (int s = 0; s < 4; s++) {
		const char *(*f)(int) = sym(strings[s]);
		for (int i = -1; i < 45; i++)
			printf("%d %d %s\n", s, i, f(i));
	}

	F(bool, is_sockaddr_valid, const void *, size_t);
	for (int family = 0; family < 40; family += 1)
		for (int len = 0; len < 40; len++) {
			unsigned char a[64] = { len, family };
			if (is_sockaddr_valid(a, 16) || is_sockaddr_valid(a, len) || is_sockaddr_valid(a, len + 1))
				printf("sa %d %d %d%d%d\n", family, len, is_sockaddr_valid(a, 16),
				    is_sockaddr_valid(a, len), is_sockaddr_valid(a, len + 1));
		}

	/* network agents */
	F(bool, session_agent_get_advisory, const void *, int, bool *, bool *, bool *, bool *, int *, const char **,
	    const char **);
	F(int, session_agent_get_advisory_interface_index, const void *, int, bool *);
	F(bool, session_get_config_id_from_network_agent, const void *, unsigned char *, uint32_t *);
	static unsigned char agent[0xd8 + 0x100];
	for (int round = 0; round < 200; round++) {
		for (size_t i = 0; i < sizeof(agent); i++)
			agent[i] = rnd(256);
		strcpy((char *)agent + 16, rnd(8) ? "NetworkExtension" : "Other");
		strcpy((char *)agent + 48, rnd(8) ? "PathController" : "Other");
		uint32_t size = rnd(8) == 0 ? 7 : rnd(2) ? 0x8c : 0x28;
		memcpy(agent + 0xd4, &size, 4);
		for (int i = 0; i < 4; i++) {
			int32_t v = rnd(5);
			memcpy(agent + 0x110 + 4 * i, &v, 4);
		}
		int index = 1 + rnd(5);
		bool b[4] = { 0 };
		int v = -1;
		const char *s1 = NULL, *s2 = NULL;
		bool r = session_agent_get_advisory(agent, index, &b[0], &b[1], &b[2], &b[3], &v, &s1, &s2);
		printf("agent %d %d%d%d%d %d %ld %ld", r, b[0], b[1], b[2], b[3], v,
		    s1 ? (long)((unsigned char *)s1 - agent) : -1, s2 ? (long)((unsigned char *)s2 - agent) : -1);
		bool flag = false;
		printf(" index %d", session_agent_get_advisory_interface_index(agent, index, &flag));
		printf(" %d", flag);
		unsigned char id[16] = { 0 };
		uint32_t type = 0;
		r = session_get_config_id_from_network_agent(agent, id, &type);
		printf(" id %d %llx %x\n", r, fnv(id, 16), type);
	}
}

static void
dump_attributes(int fd)
{
	unsigned char b[1024] = { 0 };
	socklen_t n = sizeof(b);
	int r = getsockopt(fd, SOL_SOCKET, 0x1109, b, &n);
	printf(" raw %d %d %llx", r, r ? 0 : (int)n, r ? 0 : fnv(b, n));
	int mark = -1;
	socklen_t m = sizeof(mark);
	r = getsockopt(fd, SOL_SOCKET, 0x1126, &mark, &m);
	printf(" mark %d %d\n", r, mark);
}

static void
sockets(void)
{
	F(bool, session_set_socket_attributes, int, const char *, const char *);
	F(bool, session_set_socket_tracker_attributes, int, const char *, const char *, const char *);
	F(bool, session_set_socket_context_attribute, int, const char *);
	F(bool, session_copy_socket_attributes, int, char **, char **);
	F(bool, session_copy_socket_domain_attributes, int, char **, char **, char **, char **);
	F(int, socket_set_attribution, int, int);
	F(int, socket_set_website_attribution, int, const char *);
	F(int, socket_set_is_app_initiated, int, int);
	static const char *const values[] = { NULL, "a", "apple.com", "apple.com.", ".", "",
	    "a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name-a-very-long-domain-name." };
	for (int round = 0; round < 200; round++) {
		int fd = socket(AF_INET, round & 1 ? SOCK_STREAM : SOCK_DGRAM, 0);
		const char *a = values[rnd(7)], *b = values[rnd(7)], *c = values[rnd(7)];
		int what = rnd(6);
		int r = 0;
		if (what == 0)
			r = session_set_socket_attributes(fd, a, b);
		else if (what == 1)
			r = session_set_socket_tracker_attributes(fd, a, b, c);
		else if (what == 2)
			r = session_set_socket_context_attribute(fd, a);
		else if (what == 3)
			r = socket_set_attribution(fd, rnd(4));
		else if (what == 4)
			r = socket_set_website_attribution(fd, a);
		else
			r = socket_set_is_app_initiated(fd, rnd(3));
		printf("set %d %d", what, r);
		dump_attributes(fd);
		char *o[6] = { 0 };
		r = session_copy_socket_attributes(fd, &o[0], &o[1]);
		printf(" copy %d", r);
		r = session_copy_socket_domain_attributes(fd, &o[2], &o[3], &o[4], &o[5]);
		printf(" domain %d", r);
		for (int i = 0; i < 6; i++)
			printf(" [%s]", o[i] ? o[i] : "-");
		printf("\n");
		close(fd);
	}
	printf("bad %d %d %d %d %d\n", session_set_socket_attributes(-1, "a", "b"),
	    session_set_socket_attributes(1000, NULL, NULL), socket_set_attribution(-1, 1),
	    socket_set_attribution(1000, 1), socket_set_website_attribution(1000, NULL));
	printf("none %d %d %d\n", session_copy_socket_attributes(1000, NULL, NULL),
	    session_copy_socket_domain_attributes(1000, NULL, NULL, NULL, NULL),
	    session_copy_socket_attributes(-1, NULL, NULL));
}

/* the data the library exports */
static void
data(void)
{
	static const char *const names[] = { "ne_privacy_dns_netagent_id", "ne_privacy_proxy_netagent_id",
	    "NE_TRACKER_MAX_BACKTRACE_SIZE", "NE_TRACKER_MAX_PROCNAME_SIZE", "g_ne_read_uuid_cache",
	    "g_ne_uuid_cache_hit" };
	for (int i = 0; i < 6; i++) {
		const unsigned char *p = dlsym(lib, names[i]);
		printf("%s", names[i]);
		for (int j = 0; p != NULL && j < (i < 2 ? 16 : i < 4 ? 4 : 1); j++)
			printf(" %02x", p[j]);
		printf("\n");
	}
}

/* ---- the requests to the daemons: networkextension_interpose.c prints and answers them ---- */

static int mode;
static void (*print_object)(xpc_object_t);

static xpc_object_t
reply_to(xpc_object_t request)
{
	if (mode == 0)
		return NULL;
	if (mode == 1)
		return xpc_string_create("not a dictionary");
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0), data = NULL;
	xpc_dictionary_set_int64(r, "result-code", mode == 3 || mode == 4 ? 7 : 0);
	if (mode == 4 || mode == 5) {
		data = xpc_array_create(NULL, 0);
		xpc_array_set_string(data, XPC_ARRAY_APPEND, "one");
	} else if (mode == 6)
		data = xpc_string_create("text");
	else if (mode == 7) {
		data = xpc_dictionary_create(NULL, NULL, 0);
		xpc_object_t domains = xpc_array_create(NULL, 0);
		xpc_array_set_string(domains, XPC_ARRAY_APPEND, "tracker.example");
		xpc_dictionary_set_value(data, "app-tracker-domains", domains);
		xpc_dictionary_set_string(data, "relay-identity-xpc-endpoint", "endpoint");
		xpc_dictionary_set_string(data, "relay-certificate-data", "certificate");
		xpc_dictionary_set_value(data, "cache-app-uuid", domains);
	} else if (mode == 8)
		data = xpc_data_create("bytes", 5);
	else if (mode == 9)
		data = xpc_fd_create(1);
	if (data != NULL)
		xpc_dictionary_set_value(r, "result-data", data);
	return r;
}

static void
show(const char *what, xpc_object_t o)
{
	printf("%s ", what);
	print_object(o);
	printf("\n");
}

static void
show_fd(const char *what, int fd)
{
	printf("%s %d\n", what, fd < 0 ? fd : fd > 2);
	if (fd > 2)
		close(fd);
}

#define N(ret, name, ...)	ret (*name)(__VA_ARGS__) = sym("NEHelper" #name)
#define SHOW_INT(call)		printf(#call " %lld\n", (long long)(call))

static void
helper(void)
{
	void (*set_reply)(xpc_object_t (*)(xpc_object_t)) = dlsym(RTLD_DEFAULT, "ne_test_set_reply");
	print_object = dlsym(RTLD_DEFAULT, "ne_test_print");
	if (set_reply == NULL) {
		printf("no interposer\n");
		return;
	}
	set_reply(reply_to);

	N(void, Init, void);
	N(int, CacheSetRoutes, const char *, xpc_object_t);
	N(int, CacheSetDomainDictionaries, const char *, const char *, xpc_object_t);
	N(int, CacheAddRedirectedAddress, const char *, const void *);
	N(int, CacheClearRedirectedAddresses, const char *);
	N(void, CacheClearUUIDs, void);
	N(void, CacheClearUUIDsForBundleID, const char *);
	N(int, CacheSetMatchDomains, const char *, xpc_object_t);
	N(void, CachePopulateUUIDsForConfiguration, const unsigned char *, unsigned);
	N(int, SettingsSetBool, const char *, bool);
	N(int, SettingsSetNumber, const char *, int64_t);
	N(int, SettingsSetArray, const char *, xpc_object_t);
	N(int, SettingsRemove, const char *);
	N(int, GetPFKeySocket, void);
	N(int, GetIKESocket, const void *, const void *, const char *, int);
	N(int, GetIKESocketWithResult, const void *, const void *, const char *, int, int *);
	N(int, GetKernelControlSocket, const char *);
	N(int, GetKernelControlSocketExtended, const char *, xpc_object_t);
	N(int, GetNECPSessionFD, void);
	N(int, GetRawSocket, int, int);
	N(xpc_object_t, InterfaceCreate, const char *, uint64_t, uint64_t);
	N(int, InterfaceDestroy, const char *);
	N(int, InterfaceSetAddress, const char *, const void *, const void *);
	N(int, InterfaceSetAddressWithLifetime, const char *, const void *, const void *, const void *);
	N(int, InterfaceRemoveAddress, const char *, const void *);
	N(int, InterfaceSetMTU, const char *, int);
	N(int, InterfaceSetDelegate, const char *, uint64_t, const char *);
	N(int, InterfaceSetOption, int, int, const void *, size_t);
	N(int, InterfaceSetDescription, const char *, uint64_t, const char *);
	N(xpc_object_t, CopyAggregatePathRules, void);
	N(xpc_object_t, CopyPerAppDomains, const char *, bool);
	N(xpc_object_t, HandleConfigurationsChangedBySC, xpc_object_t);
	N(bool, VPNSetEnabled, const unsigned char *, bool);
	N(bool, VPNConfigurationExists, const char *, bool);
	N(xpc_object_t, CopyAppInfo, int, const char *);
	N(xpc_object_t, CopyCurrentNetworkInfo, const char *);
	N(bool, CopyCurrentNetworkAsync, dispatch_queue_t, void (^)(bool, int64_t, xpc_object_t));
	N(void, SendRequest, xpc_object_t, dispatch_queue_t, void (^)(bool, int64_t, xpc_object_t));
	N(xpc_object_t, GetAppTrackerDomains, const char *);
	N(xpc_object_t, CopyResponse, xpc_object_t);
	N(xpc_object_t, CopyXPCEndpointForIdentityProxy, const unsigned char *, const void *, size_t);
	N(xpc_object_t, CopyXPCEndpointForIdentityProxyExtended, const unsigned char *, const void *, size_t,
	    const char *, xpc_object_t);
	N(xpc_object_t, CopyDataForCertificate, const unsigned char *, const void *, size_t);

	struct sockaddr_in a = { sizeof(a), AF_INET, 80, { 0x0100007f } }, m = { sizeof(m), AF_INET, 0, { 0xffffff } };
	static const unsigned char id[16] = { 1, 2, 3 }, zero[16];
	static const char lifetime[24] = "lifetime";
	xpc_object_t strings = xpc_array_create(NULL, 0), empty = xpc_array_create(NULL, 0);
	xpc_object_t options = xpc_dictionary_create(NULL, NULL, 0);
	xpc_array_set_string(strings, XPC_ARRAY_APPEND, "example.com");
	xpc_dictionary_set_bool(options, "option", true);
	dispatch_queue_t queue = dispatch_queue_create("test", NULL);
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	void (^handler)(bool, int64_t, xpc_object_t) = ^(bool ok, int64_t code, xpc_object_t data) {
		printf(" handler %d %lld ", ok, code);
		print_object(data);
		printf("\n");
		dispatch_semaphore_signal(done);
	};

	for (mode = 0; mode < 10; mode++) {
		int error = -5;
		printf("== mode %d\n", mode);
		Init();
		SHOW_INT(CacheSetRoutes("service", strings));
		SHOW_INT(CacheSetDomainDictionaries("service", "en0", strings));
		SHOW_INT(CacheSetDomainDictionaries("service", NULL, strings));
		SHOW_INT(CacheAddRedirectedAddress("en0", &a));
		SHOW_INT(CacheAddRedirectedAddress(NULL, &a));
		SHOW_INT(CacheClearRedirectedAddresses("en0"));
		SHOW_INT(CacheClearRedirectedAddresses(NULL));
		CacheClearUUIDs();
		CacheClearUUIDsForBundleID("org.example.app");
		SHOW_INT(CacheSetMatchDomains("service", strings));
		/* macOS traps here without a dictionary reply */
		if (mode > 1)
			CachePopulateUUIDsForConfiguration(id, 501);
		SHOW_INT(SettingsSetBool("name", true));
		SHOW_INT(SettingsSetNumber("name", -3));
		SHOW_INT(SettingsSetArray("name", strings));
		SHOW_INT(SettingsSetArray("CriticalDomains", strings));
		SHOW_INT(SettingsSetArray("name", NULL));
		SHOW_INT(SettingsSetArray("name", options));
		SHOW_INT(SettingsSetArray("", strings));
		SHOW_INT(SettingsRemove("name"));
		SHOW_INT(SettingsRemove(""));
		show_fd("pfkey", GetPFKeySocket());
		show_fd("ike", GetIKESocket(&a, &m, "en0", 42));
		show_fd("ike", GetIKESocketWithResult(&a, &m, NULL, 0, &error));
		printf("error %d\n", error);
		error = -5;
		show_fd("ike", GetIKESocketWithResult(NULL, &m, NULL, 0, &error));
		printf("error %d\n", error);
		show_fd("control", GetKernelControlSocket("com.example.control"));
		show_fd("control", GetKernelControlSocketExtended("com.example.control", options));
		show_fd("control", GetKernelControlSocketExtended(NULL, options));
		show_fd("necp", GetNECPSessionFD());
		show_fd("raw", GetRawSocket(AF_INET, 1));
		show("create", InterfaceCreate("utun", 1, 2));
		show("create", InterfaceCreate(NULL, 1, 2));
		SHOW_INT(InterfaceDestroy("utun0"));
		SHOW_INT(InterfaceDestroy(NULL));
		SHOW_INT(InterfaceSetAddress("utun0", &a, &m));
		SHOW_INT(InterfaceSetAddress("utun0", &a, NULL));
		SHOW_INT(InterfaceSetAddress("utun0", NULL, &m));
		SHOW_INT(InterfaceSetAddressWithLifetime("utun0", &a, &m, lifetime));
		SHOW_INT(InterfaceRemoveAddress("utun0", &a));
		SHOW_INT(InterfaceRemoveAddress("utun0", NULL));
		SHOW_INT(InterfaceSetMTU("utun0", 1400));
		SHOW_INT(InterfaceSetMTU(NULL, 1400));
		SHOW_INT(InterfaceSetDelegate("utun0", 2, "en0"));
		SHOW_INT(InterfaceSetDelegate("utun0", 2, NULL));
		SHOW_INT(InterfaceSetOption(1, 3, "abc", 3));
		SHOW_INT(InterfaceSetOption(1, 3, NULL, 3));
		SHOW_INT(InterfaceSetOption(-1, 3, "abc", 3));
		SHOW_INT(InterfaceSetDescription("utun0", 1, "a tunnel"));
		SHOW_INT(InterfaceSetDescription("utun0", 1, NULL));
		show("rules", CopyAggregatePathRules());
		show("domains", CopyPerAppDomains("com.apple.mail", true));
		show("domains", CopyPerAppDomains("com.apple.Safari", false));
		show("domains", CopyPerAppDomains("com.apple.mailx", true));
		show("domains", CopyPerAppDomains(NULL, true));
		show("changed", HandleConfigurationsChangedBySC(strings));
		show("changed", HandleConfigurationsChangedBySC(empty));
		show("changed", HandleConfigurationsChangedBySC(NULL));
		SHOW_INT(VPNSetEnabled(id, true));
		SHOW_INT(VPNConfigurationExists("org.example.app", true));
		SHOW_INT(VPNConfigurationExists(NULL, false));
		show("app", CopyAppInfo(1, "org.example.app"));
		show("wifi", CopyCurrentNetworkInfo("en0"));
		bool sent = CopyCurrentNetworkAsync(queue, handler);
		dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5000000000ull));
		SHOW_INT(sent);
		for (int c = 0; c < 17; c += c == 1 ? 13 : 1) {
			xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
			xpc_dictionary_set_uint64(r, "delegate-class-id", c);
			SendRequest(r, queue, handler);
			dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5000000000ull));
			show("response", CopyResponse(r));
		}
		show("response", CopyResponse(NULL));
		show("tracker", GetAppTrackerDomains("org.example.app"));
		show("tracker", GetAppTrackerDomains(NULL));
		show("endpoint", CopyXPCEndpointForIdentityProxy(id, "ref", 3));
		show("endpoint", CopyXPCEndpointForIdentityProxyExtended(id, "ref", 3, "example.com", options));
		show("endpoint", CopyXPCEndpointForIdentityProxyExtended(id, "ref", 3, "", NULL));
		show("endpoint", CopyXPCEndpointForIdentityProxy(zero, "ref", 3));
		show("endpoint", CopyXPCEndpointForIdentityProxy(id, NULL, 3));
		show("certificate", CopyDataForCertificate(id, "ref", 3));
		show("certificate", CopyDataForCertificate(id, "ref", 0));
	}
}

/* the UUID cache: the interposer gives the file instead of the one in /Library/Preferences */
static void
uuids(void)
{
	void (*set_reply)(xpc_object_t (*)(xpc_object_t)) = dlsym(RTLD_DEFAULT, "ne_test_set_reply");
	print_object = dlsym(RTLD_DEFAULT, "ne_test_print");
	if (set_reply == NULL) {
		printf("no interposer\n");
		return;
	}
	set_reply(reply_to);
	F(xpc_object_t, copy_cached_uuids_for_bundle_identifier, const char *, bool);
	F(xpc_object_t, copy_cached_bundle_identifier_for_uuid, const unsigned char *);
	F(xpc_object_t, copy_uuid_cache, void);
	F(void, force_reset_uuid_cache, void);
	F(char *, session_copy_os_version_string, void);
	F(bool, session_get_boot_session_uuid, unsigned char *);
	F(xpc_object_t, copy_signing_identifier_for_pid, int);
	F(xpc_object_t, copy_signature_info_for_pid, int);
	N(xpc_object_t, CacheCopyAppUUIDMapping, const char *, const char *);
	N(xpc_object_t, CacheCopyAppUUIDMappingExtended, const char *, const char *, bool);
	N(xpc_object_t, CacheCopyAppUUIDMappingForUIDExtended, unsigned, const char *, const char *, bool);
	N(xpc_object_t, CacheCopySigningIdentifierMapping, const unsigned char *);
	const bool *read_flag = dlsym(lib, "g_ne_read_uuid_cache"), *hit_flag = dlsym(lib, "g_ne_uuid_cache_hit");

	unsigned char boot[16] = { 0 };
	char *version = session_copy_os_version_string();
	printf("version %s boot %d\n", version, session_get_boot_session_uuid(boot));
	show("self", copy_signing_identifier_for_pid(getpid()));
	show("launchd", copy_signing_identifier_for_pid(1));
	show("none", copy_signing_identifier_for_pid(99999));
	show("info", copy_signature_info_for_pid(getpid()));
	show("info", copy_signature_info_for_pid(99999));

	static const char path[] = "/tmp/ne_uuidcache.plist";
	setenv("NE_TEST_UUIDCACHE", path, 1);
	static const char *const identifiers[] = { "com.a", "com.a.longer", "com.b", "com.empty", "com.bad",
	    "com.syn", "com.both", "com.missing" };
	unsigned char u[4][16];
	for (int i = 0; i < 4; i++)
		memset(u[i], i + 1, 16);

	for (int c = 0; c < 8; c++) {
		printf("== cache %d\n", c);
		FILE *f = fopen(path, "w");
		fprintf(f, "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>");
		if (c != 1)
			fprintf(f, "<key>os-version</key><string>%s</string>", c == 2 ? "wrong" : version);
		if (c != 3) {
			fprintf(f, "<key>boot-uuid</key><data>");
			/* base64 of the 16 bytes */
			unsigned char b[18] = { 0 };
			memcpy(b, boot, 16);
			if (c == 4)
				b[0] ^= 1;
			static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
			for (int i = 0; i < 18; i += 3) {
				unsigned v = b[i] << 16 | b[i + 1] << 8 | b[i + 2];
				char q[5] = { t[v >> 18], t[v >> 12 & 63], t[v >> 6 & 63], t[v & 63], 0 };
				if (i == 15)
					q[2] = q[3] = '=';
				fputs(q, f);
			}
			fprintf(f, "</data>");
		}
		const char *u1 = "AQEBAQEBAQEBAQEBAQEBAQ==", *u2 = "AgICAgICAgICAgICAgICAg==",
		    *u3 = "AwMDAwMDAwMDAwMDAwMDAw==";
		if (c != 5)
			fprintf(f,
			    "<key>uuid-mappings</key><dict><key>com.a.longer</key><array><data>%s</data></array>"
			    "<key>com.a</key><array><data>%s</data><data>%s</data></array>"
			    "<key>com.b</key><array><data>%s</data></array><key>com.empty</key><array/>"
			    "<key>com.bad</key><array><string>no</string></array><key>com.both</key><array/></dict>",
			    u1, u1, u2, u2);
		fprintf(f, "<key>synthesized-uuid-mappings</key><dict><key>com.syn</key><data>%s</data>"
		    "<key>com.both</key><data>%s</data></dict></dict></plist>", u3, u3);
		if (c == 6)
			for (int i = 0; i < 0x20000; i++)
				fputc(' ', f);
		if (c == 7)
			rewind(f), fprintf(f, "garbage");
		fclose(f);
		force_reset_uuid_cache();
		show("cache", copy_uuid_cache() != NULL ? xpc_string_create("read") : NULL);
		for (size_t i = 0; i < sizeof(identifiers) / sizeof(identifiers[0]); i++)
			for (int syn = 0; syn < 2; syn++) {
				force_reset_uuid_cache();
				printf("%s %d ", identifiers[i], syn);
				print_object(copy_cached_uuids_for_bundle_identifier(identifiers[i], syn));
				printf(" %d %d\n", *read_flag, *hit_flag);
			}
		for (int i = 0; i < 4; i++) {
			show("identifier", copy_cached_bundle_identifier_for_uuid(u[i]));
			printf("flags %d %d\n", *read_flag, *hit_flag);
			show("mapping", CacheCopySigningIdentifierMapping(u[i]));
		}
		for (mode = 0; mode < 8; mode += 7) {
			show("app", CacheCopyAppUUIDMapping("com.a", NULL));
			show("app", CacheCopyAppUUIDMapping("com.empty", NULL));
			show("app", CacheCopyAppUUIDMapping("com.bad", NULL));
			show("app", CacheCopyAppUUIDMapping("com.missing", NULL));
			show("app", CacheCopyAppUUIDMapping("com.a", "/bin/ls"));
			show("app", CacheCopyAppUUIDMappingExtended("com.missing", NULL, true));
			show("app", CacheCopyAppUUIDMappingForUIDExtended(501, "com.missing", "/bin/ls", true));
			show("app", CacheCopyAppUUIDMapping(NULL, NULL));
		}
	}
	unlink(path);
}

/* ---- sessions: the interposer is nesessionmanager ---- */

static int session_mode;

static xpc_object_t
manager_reply(xpc_object_t request)
{
	int64_t command = xpc_dictionary_get_int64(request, "SessionCommandType");
	int64_t client = xpc_dictionary_get_int64(request, "SessionClientType");

	if (session_mode == 0)
		return NULL;	/* the connection is gone */
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	if (session_mode == 1)
		return r;
	if (command == 1)
		xpc_dictionary_set_int64(r, "SessionStatus", session_mode);
	if (command == 4) {
		if (session_mode == 3)
			xpc_dictionary_set_string(r, "SessionPrimaryPluginEndpoint", "no");
	}
	if (command == 6 || command == 7) {
		const char *key = command == 6 ? "SessionInfo" : "SessionAppPushSendMessageResult";
		xpc_object_t info = xpc_dictionary_create(NULL, NULL, 0);
		xpc_dictionary_set_int64(info, "n", session_mode);
		if (session_mode == 3)
			xpc_dictionary_set_string(r, key, "not a dictionary");
		else
			xpc_dictionary_set_value(r, key, info);
	}
	if (client == 3 && session_mode != 3) {
		unsigned char u[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
		xpc_dictionary_set_uuid(r, "MachOUUID", u);
	}
	if (client == 4)
		xpc_dictionary_set_bool(r, "DeviceCommunicationExceptionResult", session_mode != 3);
	return r;
}

static void
settle(dispatch_queue_t q)
{
	usleep(100000);
	dispatch_sync(q, ^{});
	usleep(20000);
}

static void
session(void)
{
	void (*set_reply)(xpc_object_t (*)(xpc_object_t)) = dlsym(RTLD_DEFAULT, "ne_test_set_reply");
	void (*event)(xpc_object_t, dispatch_queue_t) = dlsym(RTLD_DEFAULT, "ne_test_event");
	print_object = dlsym(RTLD_DEFAULT, "ne_test_print");
	if (set_reply == NULL) {
		printf("no interposer\n");
		return;
	}
	set_reply(manager_reply);
	F(void *, session_create, const unsigned char *, int);
	F(void, session_retain, void *);
	F(void, session_release, void *);
	F(void, session_cancel, void *);
	F(void, session_set_event_handler, void *, dispatch_queue_t, void (^)(int, void *));
	F(int, session_get_type, void *);
	F(void, session_get_configuration_id, void *, unsigned char *);
	F(void, session_get_status, void *, dispatch_queue_t, void (^)(int));
	F(void, session_get_info, void *, int, dispatch_queue_t, void (^)(xpc_object_t));
	F(void, session_get_info2, void *, int, bool, dispatch_queue_t, void (^)(xpc_object_t));
	F(void, session_local_communication_send_info, void *, int, xpc_object_t, dispatch_queue_t,
	    void (^)(xpc_object_t));
	F(void, session_establish_ipc, void *, dispatch_queue_t, void (^)(xpc_object_t));
	F(void, session_send_barrier, void *);
	F(bool, session_copy_security_session_info, void *, unsigned *, unsigned *);
	F(void, session_start, void *);
	F(void, session_start_with_options, void *, xpc_object_t);
	F(void, session_start_on_behalf_of, void *, xpc_object_t, unsigned, unsigned, unsigned, unsigned, int);
	F(void, session_stop, void *);
	F(void, session_fetch_server_parameters, void *);
	F(void, session_reset_cache, void *);
	F(void, session_stop_all_with_plugin_type, const char *, dispatch_queue_t, void (^)(void));
	F(bool, session_manager_is_running, void);
	F(bool, session_manager_has_active_sessions, void);
	F(bool, session_disable_restrictions, void);
	F(bool, session_map_interface_to_provider_uuid, const char *, unsigned char *);
	F(bool, session_set_device_communication_exception, bool);

	dispatch_queue_t q = dispatch_queue_create("test", NULL);
	printf("manager %d %d %d\n", session_manager_is_running(), session_manager_has_active_sessions(),
	    session_disable_restrictions());

	unsigned char id[16] = { 9, 9, 9 }, out[16];
	void *s = session_create(id, 1), *t = session_create(id, 1), *o = session_create(id, 2);
	printf("handles %d %d %d types %d %d\n", s != NULL, s != t, s != o, session_get_type(s), session_get_type(o));
	session_get_configuration_id(s, out);
	printf("id %d\n", memcmp(id, out, 16));
	session_retain(s);
	session_release(s);

	void (^status)(int) = ^(int v) { printf("status %d\n", v); };
	void (^info)(xpc_object_t) = ^(xpc_object_t v) {
		printf("info ");
		print_object(v);
		printf("\n");
	};
	session_mode = 3;
	session_set_event_handler(s, q, ^(int e, void *d) { printf("s event %d %d\n", e, d != NULL); });
	settle(q);
	session_set_event_handler(t, q, ^(int e, void *d) { printf("t event %d %d\n", e, d != NULL); });
	settle(q);

	for (session_mode = 1; session_mode < 6; session_mode++) {
		printf("== mode %d\n", session_mode);
		session_get_status(s, q, status);
		settle(q);
		session_get_status(t, q, status);
		settle(q);
		session_get_info(s, 2, q, info);
		settle(q);
		xpc_object_t options = xpc_dictionary_create(NULL, NULL, 0);
		xpc_dictionary_set_bool(options, "o", true);
		session_get_info2(s, 3, session_mode & 1, q, info);
		settle(q);
		session_local_communication_send_info(s, 4, options, q, info);
		settle(q);
		session_local_communication_send_info(s, 4, NULL, q, info);
		settle(q);
		session_establish_ipc(s, q, info);
		settle(q);
		unsigned b = 7, a = 7;
		printf("security %d", session_copy_security_session_info(s, &b, &a));
		printf(" %u %u\n", b, a);
		printf("map %d", session_map_interface_to_provider_uuid("utun3", out));
		printf(" %02x%02x\n", out[0], out[15]);
		printf("exception %d\n", session_set_device_communication_exception(session_mode & 1));
		session_start(s);
		settle(q);
		session_get_status(s, q, status);
		settle(q);
		session_start_on_behalf_of(s, options, 0, 0, 501, 20, 1234);
		settle(q);
		session_stop(s);
		settle(q);
		session_stop(s);
		settle(q);
		session_start_with_options(s, options);
		settle(q);
		session_fetch_server_parameters(s);
		session_reset_cache(s);
		session_send_barrier(s);
		settle(q);
		session_stop_all_with_plugin_type("x", q, ^{ printf("stopped all\n"); });
		settle(q);
	}
	printf("null map %d\n", session_map_interface_to_provider_uuid(NULL, out));

	dispatch_queue_t mine = dlsym(RTLD_DEFAULT, "ne_test_set_reply") ? dispatch_queue_create("events", NULL) : NULL;
	session_mode = 3;
	for (int64_t type = 0; type < 5; type++) {
		printf("== notification %lld\n", (long long)type);
		xpc_object_t e = xpc_dictionary_create(NULL, NULL, 0);
		xpc_dictionary_set_int64(e, "SessionNotificationType", type);
		event(e, mine);
		settle(q);
	}
	/* the last connection made is the one of the other type's session */
	session_set_event_handler(o, q, ^(int e, void *d) { printf("o event %d %d\n", e, d != NULL); });
	settle(q);
	session_get_status(o, q, status);
	settle(q);
	printf("== connection invalid\n");
	session_start(o);
	settle(q);
	event((xpc_object_t)XPC_ERROR_CONNECTION_INVALID, mine);
	settle(q);
	session_get_status(o, q, status);
	settle(q);

	printf("== cancel\n");
	session_cancel(s);
	session_cancel(s);
	session_cancel(NULL);
	settle(q);
	session_set_event_handler(t, q, NULL);
	session_cancel(t);
	settle(q);
	session_release(s);
	session_release(t);
	session_release(o);
	settle(q);
	printf("end\n");
}

/* ---- the on-demand cache nehelper gives ---- */

static xpc_object_t on_demand;

static xpc_object_t
cache_reply(xpc_object_t request)
{
	if (on_demand == NULL)
		return NULL;
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_uint64(r, "result-code", 0);
	xpc_dictionary_set_value(r, "result-data", on_demand);
	return r;
}

static xpc_object_t
datas(const void *bytes, size_t each, size_t count)
{
	xpc_object_t a = xpc_array_create(NULL, 0);
	for (size_t i = 0; i < count; i++) {
		xpc_object_t d = xpc_data_create((const char *)bytes + i * each, each);
		xpc_array_append_value(a, d);
	}
	return a;
}

static xpc_object_t
dict(const char *key, xpc_object_t value)
{
	xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
	if (value != NULL)
		xpc_dictionary_set_value(d, key, value);
	return d;
}

static xpc_object_t
subnets(const char *a4, const char *m4, const char *a6, const char *m6)
{
	unsigned char b4[4], k4[4], b6[16], k6[16];
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	if (a4 != NULL) {
		inet_pton(AF_INET, a4, b4);
		xpc_object_t f = dict("subnet-addresses", datas(b4, 4, 1));
		if (m4 != NULL) {
			inet_pton(AF_INET, m4, k4);
			xpc_dictionary_set_value(f, "subnet-masks", datas(k4, 4, 1));
		}
		xpc_dictionary_set_value(r, "ipv4-subnets", f);
	}
	if (a6 != NULL) {
		inet_pton(AF_INET6, a6, b6);
		xpc_object_t f = dict("subnet-addresses", datas(b6, 16, 1));
		if (m6 != NULL) {
			inet_pton(AF_INET6, m6, k6);
			xpc_dictionary_set_value(f, "subnet-masks", datas(k6, 16, 1));
		}
		xpc_dictionary_set_value(r, "ipv6-subnets", f);
	}
	return r;
}

static void
ondemand(void)
{
	void (*set_reply)(xpc_object_t (*)(xpc_object_t)) = dlsym(RTLD_DEFAULT, "ne_test_set_reply");
	print_object = dlsym(RTLD_DEFAULT, "ne_test_print");
	if (set_reply == NULL) {
		printf("no interposer\n");
		return;
	}
	set_reply(cache_reply);
	F(void, session_clear_caches, void);
	F(bool, session_address_matches_subnets, const struct sockaddr *, xpc_object_t);
	F(bool, session_service_matches_address, const unsigned char *, int, const struct sockaddr *, const char *,
	    bool *);
	F(bool, session_service_matches_address_for_interface, const unsigned char *, int, const struct sockaddr *,
	    const char *, const char *, bool *);
	F(unsigned, session_service_get_dns_service_id, const unsigned char *, int, const char *);
	F(unsigned, session_service_get_dns_service_id_for_interface, const unsigned char *, int, const char *,
	    const char *);
	F(xpc_object_t, session_service_copy_cached_match_domains, const unsigned char *, int);

	static const char *const addresses[] = { "10.1.2.3", "10.1.9.9", "10.2.0.1", "192.168.1.5", "172.16.0.1",
	    "fd00::1", "fd00::2", "fd01::1", "2001:db8::1" };
	struct sockaddr_storage sa[9];
	for (int i = 0; i < 9; i++) {
		memset(&sa[i], 0, sizeof(sa[i]));
		struct sockaddr_in *in = (void *)&sa[i];
		struct sockaddr_in6 *in6 = (void *)&sa[i];
		if (inet_pton(AF_INET, addresses[i], &in->sin_addr) == 1) {
			in->sin_len = sizeof(*in);
			in->sin_family = AF_INET;
		} else {
			inet_pton(AF_INET6, addresses[i], &in6->sin6_addr);
			in6->sin6_len = sizeof(*in6);
			in6->sin6_family = AF_INET6;
		}
	}
	xpc_object_t sets[] = {
		subnets("10.1.0.0", "255.255.0.0", "fd00::", "ffff::"), subnets("10.1.2.3", NULL, "fd00::1", NULL),
		subnets("10.1.9.9", "255.255.255.255", NULL, NULL), subnets(NULL, NULL, NULL, NULL),
		dict("ipv4-subnets", dict("subnet-addresses", datas("ab", 2, 1))),
	};
	for (int i = 0; i < 5; i++)
		for (int j = 0; j < 9; j++)
			printf("subnet %d %s %d\n", i, addresses[j],
			    session_address_matches_subnets((void *)&sa[j], sets[i]));
	printf("subnet null %d %d\n", session_address_matches_subnets(NULL, sets[0]),
	    session_address_matches_subnets((void *)&sa[0], NULL));

	unsigned char id[16] = { 0xab, 0xcd, 0xef, 1, 2, 3 };
	static const char uuid[] = "ABCDEF01-0203-0000-0000-000000000000";
	static const char *const hosts[] = { "www.corp.example", "corp.example", "bad.example", "other.org", "",
	    NULL };
	xpc_object_t entry = xpc_dictionary_create(NULL, NULL, 0);
	{
		xpc_object_t names = xpc_array_create(NULL, 0), failed = xpc_array_create(NULL, 0);
		xpc_array_set_string(names, XPC_ARRAY_APPEND, "corp.example");
		xpc_array_set_string(failed, XPC_ARRAY_APPEND, "bad.example");
		xpc_object_t list = xpc_array_create(NULL, 0);
		xpc_object_t a = dict("service-domains", names), b = dict("service-domains", failed);
		xpc_dictionary_set_int64(a, "service-dns-service", 7);
		xpc_dictionary_set_int64(b, "service-dns-service", 9);
		xpc_dictionary_set_bool(b, "service-probe-failed", true);
		xpc_array_append_value(list, a);
		xpc_array_append_value(list, b);
		xpc_dictionary_set_value(entry, "en0", dict("service-domain-info", list));
		xpc_dictionary_set_value(entry, "match-domains", names);
		xpc_dictionary_set_value(entry, "included-routes", sets[0]);
		xpc_dictionary_set_value(entry, "excluded-routes", sets[2]);
	}
	xpc_object_t types = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_value(types, "vpn", entry);
	xpc_dictionary_set_value(types, "appvpn", entry);
	xpc_object_t cache = dict("services", dict(uuid, types));
	xpc_dictionary_set_value(cache, "redirected-addresses", dict("en0", subnets("192.168.1.0", "255.255.255.0",
	    NULL, NULL)));

	for (int c = 0; c < 3; c++) {
		on_demand = c == 0 ? NULL : c == 1 ? xpc_string_create("no") : cache;
		printf("== cache %d\n", c);
		session_clear_caches();
		for (int type = 0; type < 4; type++) {
			printf("type %d ", type);
			print_object(session_service_copy_cached_match_domains(id, type));
			printf("\n");
			for (int h = 0; h < 6; h++) {
				printf("dns %u %u %u\n", session_service_get_dns_service_id(id, type, hosts[h]),
				    session_service_get_dns_service_id_for_interface(id, type, hosts[h], "en0"),
				    session_service_get_dns_service_id_for_interface(id, type, hosts[h], "en1"));
				for (int j = 0; j < 9; j++) {
					bool f = true, g = true;
					int r = session_service_matches_address_for_interface(id, type, (void *)&sa[j],
					    "en0", hosts[h], &f);
					int p = session_service_matches_address(id, type, (void *)&sa[j], hosts[h], &g);
					printf("match %s %d %d %d %d\n", addresses[j], r, f, p, g);
				}
			}
		}
		printf("null %d %u ", session_service_matches_address_for_interface(id, 1, (void *)&sa[0], NULL, "a",
		    NULL), session_service_get_dns_service_id_for_interface(id, 1, "a", NULL));
		print_object(session_service_copy_cached_match_domains(id, 1));
		printf("\n");
	}
}

/* ---- the destinations that stay when NECP drops everything ---- */

static void
plist(const char *path, const char *body)
{
	if (body == NULL) {
		unlink(path);
		return;
	}
	FILE *f = fopen(path, "w");
	if (*body != '\0')
		fprintf(f, "<?xml version=\"1.0\"?><plist version=\"1.0\">%s</plist>", body);
	fclose(f);
}

#define ENTRY(level, address, prefix) "<dict><key>Level</key>" level "<key>Address</key><string>" address \
	"</string><key>Prefix</key><integer>" prefix "</integer></dict>"
#define S(x) "<string>" x "</string>"

static void
drop(void)
{
	void (*necp)(const void *, int) = dlsym(RTLD_DEFAULT, "ne_test_necp");
	print_object = dlsym(RTLD_DEFAULT, "ne_test_print");
	if (necp == NULL) {
		printf("no interposer\n");
		return;
	}
	F(int, session_add_necp_drop_dest_from_path, const char *);
	F(int, session_add_necp_drop_dest_from_dest_list, xpc_object_t);
	F(int, session_initialize_necp_drop_dest, void);
	F(int, session_initialize_necp_drop_all, void);
	int (*check_alf)(void) = dlsym(lib, "check_alf_plist_if_enabled");
	xpc_object_t (*copy_list)(void) = dlsym(lib, "necp_drop_dest_copy_dest_entry_list");

	static const char list_path[] = "/tmp/ne_list.plist", necp_path[] = "/tmp/ne_necp.plist",
	    alf_path[] = "/tmp/ne_alf.plist", terminus[] = "/tmp/ne_terminus.plist", neutil[] = "/tmp/ne_neutil.plist";
	setenv("NE_TEST_NECP", necp_path, 1);
	setenv("NE_TEST_ALF", alf_path, 1);
	setenv("NE_TEST_TERMINUS", terminus, 1);
	setenv("NE_TEST_NEUTIL", neutil, 1);

	static const char *const lists[] = {
		"<array/>",
		"<array>" ENTRY(S("Control"), "10.0.0.0", "8") ENTRY(S("High"), "fd00::", "16") "</array>",
		"<array>" ENTRY(S("PrivilegedTunnel"), "1.2.3.4", "32") ENTRY(S("Default"), "1.2.3.4", "32")
		    ENTRY(S("Default"), "1.2.3.4", "32") ENTRY(S("Low"), "::1", "128") "</array>",
		"<array>" ENTRY("<integer>1</integer>", "10.0.0.1", "24") ENTRY("<integer>2</integer>", "10.0.0.2", "24")
		    ENTRY("<integer>3</integer>", "10.0.0.3", "24") "</array>",
		"<array>" ENTRY("<integer>9</integer>", "10.0.0.3", "24") "</array>",
		"<array>" ENTRY("<integer>10</integer>", "10.0.0.3", "24") "</array>",
		"<array>" ENTRY(S("Control1"), "10.0.0.3", "24") "</array>",
		"<array>" ENTRY(S("High1"), "10.0.0.3", "24") "</array>",
		"<array>" ENTRY(S("control"), "10.0.0.3", "24") "</array>",
		"<array>" ENTRY(S("High"), "10.0.0.3", "33") "</array>",
		"<array>" ENTRY(S("High"), "10.0.0.3", "0") "</array>",
		"<array>" ENTRY(S("High"), "fd00::1", "129") "</array>",
		"<array>" ENTRY(S("High"), "nonsense", "8") "</array>",
		"<array>" ENTRY(S("High"), "10.0.0.3", "8") "<string>x</string></array>",
		"<array><dict><key>Level</key>" S("High") "<key>Address</key>" S("1.1.1.1") "</dict></array>",
		"<array><dict><key>Level</key>" S("High") "<key>Address</key>" S("1.1.1.1")
		    "<key>Prefix</key><integer>8</integer><key>Other</key><true/></dict></array>",
		"<array>" ENTRY(S("High"), "1.0.0.1", "8") ENTRY(S("High"), "1.0.0.2", "8") ENTRY(S("High"), "1.0.0.3", "8")
		    ENTRY(S("High"), "1.0.0.4", "8") ENTRY(S("High"), "1.0.0.5", "8") ENTRY(S("High"), "1.0.0.6", "8")
		    ENTRY(S("High"), "1.0.0.7", "8") ENTRY(S("High"), "1.0.0.8", "8") "</array>",
		"<array>" ENTRY(S("High"), "1.0.0.1", "8") ENTRY(S("High"), "1.0.0.2", "8") ENTRY(S("High"), "1.0.0.3", "8")
		    ENTRY(S("High"), "1.0.0.4", "8") ENTRY(S("High"), "1.0.0.5", "8") ENTRY(S("High"), "1.0.0.6", "8")
		    ENTRY(S("High"), "1.0.0.7", "8") ENTRY(S("High"), "1.0.0.8", "8") ENTRY(S("High"), "1.0.0.9", "8")
		    "</array>",
		"<dict/>", "", NULL, "junk" };

	unsigned char table[0x144];
	memset(table, 0, sizeof(table));
	table[0] = 3;
	static const unsigned char entries[3][20] = {
		{ 4, 0, 0, 0, 0, 0, 0, 0, 24, 16, 2, 0, 0, 192, 168, 1, 0 },
		{ 10, 0, 0, 0, 0, 0, 0, 0, 64, 28, 30, 0, 0, 0, 0, 0, 0 },
		{ 77, 0, 0, 0, 0, 0, 0, 0, 8, 16, 2, 0, 0, 1, 2, 3, 4 } };
	for (int i = 0; i < 3; i++)
		memcpy(table + 4 + 40 * i, entries[i], 20);

	for (int fail = 0; fail < 3; fail++) {
		necp(table, fail);
		printf("== fail %d\n", fail);
		show("entries", copy_list());
		for (int i = 0; i < (int)(sizeof(lists) / sizeof(lists[0])); i++) {
			plist(list_path, lists[i]);
			printf("list %d\n", i);
			printf("path %d\n", session_add_necp_drop_dest_from_path(list_path));
			xpc_object_t x = NULL;
			if (lists[i] != NULL && *lists[i] == '<') {
				FILE *f = fopen(list_path, "r");
				char buf[4096];
				size_t n = fread(buf, 1, sizeof(buf), f);
				fclose(f);
				x = xpc_create_from_plist(buf, n);
			}
			if (x != NULL)
				printf("array %d\n", session_add_necp_drop_dest_from_dest_list(x));
			plist(terminus, lists[i]);
			plist(neutil, NULL);
			printf("init %d\n", session_initialize_necp_drop_dest());
			plist(neutil, lists[1]);
			printf("init both %d\n", session_initialize_necp_drop_dest());
		}
		plist(terminus, NULL);
		plist(neutil, NULL);
		static const char *const levels[] = { NULL, "", "junk", "<dict/>",
		    "<dict><key>drop_all_level</key>" S("High") "</dict>",
		    "<dict><key>drop_all_level</key>" S("Last") "</dict>",
		    "<dict><key>drop_all_level</key>" S("x") "</dict>",
		    "<dict><key>drop_all_level</key><integer>2</integer></dict>",
		    "<dict><key>drop_all_level</key><integer>0</integer></dict>",
		    "<dict><key>drop_all_level</key><integer>50</integer></dict>" };
		static const char *const alfs[] = { NULL, "junk", "<dict/>",
		    "<dict><key>enable_drop_all</key><integer>1</integer></dict>",
		    "<dict><key>enable_drop_all</key><integer>1</integer><key>globalstate</key><integer>2</integer></dict>",
		    "<dict><key>enable_drop_all</key><integer>0</integer><key>globalstate</key><integer>1</integer></dict>" };
		for (int a = 0; a < 6; a++) {
			plist(alf_path, alfs[a]);
			printf("alf %d %d\n", a, check_alf());
			for (int l = 0; l < 10; l++) {
				plist(necp_path, levels[l]);
				printf("level %d %d\n", l, session_initialize_necp_drop_all());
			}
		}
		printf("missing %d\n", session_add_necp_drop_dest_from_path("/nonexistent"));
	}
	unlink(list_path);
	unlink(necp_path);
	unlink(alf_path);
	unlink(terminus);
	unlink(neutil);
}

/* ---- flow divert tokens ---- */

static xpc_object_t
token_reply(xpc_object_t request)
{
	if (xpc_dictionary_get_int64(request, "SessionCommandType") != 6)
		return xpc_dictionary_create(NULL, NULL, 0);
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0), info = xpc_dictionary_create(NULL, NULL, 0);
	if (session_mode == 1)
		xpc_dictionary_set_data(info, "SessionFlowDivertTokenKey", "token", 5);
	if (session_mode == 2)
		xpc_dictionary_set_string(info, "SessionFlowDivertTokenKey", "token");
	xpc_dictionary_set_value(r, "SessionInfo", info);
	return r;
}

static void
data_line(const char *what, xpc_object_t o)
{
	printf("%s ", what);
	print_object(o);
	printf("\n");
}

static void
flow(void)
{
	void (*set_reply)(xpc_object_t (*)(xpc_object_t)) = dlsym(RTLD_DEFAULT, "ne_test_set_reply");
	print_object = dlsym(RTLD_DEFAULT, "ne_test_print");
	if (set_reply == NULL) {
		printf("no interposer\n");
		return;
	}
	set_reply(token_reply);
	F(xpc_object_t, session_policy_copy_flow_divert_token, const unsigned char *, uint32_t, xpc_object_t,
	    const char *);
	F(xpc_object_t, session_policy_copy_flow_divert_token_with_key, uint32_t, xpc_object_t, const char *,
	    xpc_object_t);
	F(xpc_object_t, session_copy_app_data_from_flow_divert_token, xpc_object_t);
	F(xpc_object_t, session_copy_app_data_from_flow_divert_socket, int);

	struct sockaddr_in in = { sizeof(in), AF_INET, htons(80), { 0 } }, zero = in;
	struct sockaddr_in6 in6 = { sizeof(in6), AF_INET6 }, zero6 = in6;
	inet_pton(AF_INET, "10.1.2.3", &in.sin_addr);
	inet_pton(AF_INET6, "fd00::1", &in6.sin6_addr);
	struct sockaddr_in bad = in, shorter = in;
	bad.sin_family = AF_UNIX;
	shorter.sin_len = 8;
	const struct { const char *name; const char *host; const void *address; size_t length; int64_t port;
	    int multipath; const char *app; uint64_t unit; } cases[] = {
		{ "none", NULL, NULL, 0, 80, 0, NULL, 0 }, { "host", "example.org", NULL, 0, 443, 0, NULL, 0 },
		{ "host no port", "example.org", NULL, 0, 0, 0, NULL, 0 }, { "empty host", "", &in, 16, 80, 0, NULL, 0 },
		{ "v4", NULL, &in, 16, 80, 1, NULL, 0 }, { "v4 zero", NULL, &zero, 16, 80, 0, NULL, 0 },
		{ "v4 no port", NULL, &in, 16, 0, 0, NULL, 0 }, { "v6", NULL, &in6, 28, 80, 0, "app", 0 },
		{ "v6 zero", NULL, &zero6, 28, 80, 0, NULL, 0 }, { "family", NULL, &bad, 16, 80, 0, NULL, 0 },
		{ "short", NULL, &shorter, 16, 80, 0, NULL, 0 }, { "cut", NULL, &in, 12, 80, 0, NULL, 0 },
		{ "both", "example.org", &in, 16, 70000, 1, "application", 258 }, { "empty app", "a", NULL, 0, 1, 0, "", 7 },
	};
	xpc_object_t key = xpc_data_create("0123456789abcdef0123456789abcdef", 32);
	unsigned char null_id[16] = { 0 }, id[16] = { 5, 5 };

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		xpc_object_t p = xpc_dictionary_create(NULL, NULL, 0);
		if (cases[i].host != NULL)
			xpc_dictionary_set_string(p, "flow-host-name", cases[i].host);
		if (cases[i].address != NULL)
			xpc_dictionary_set_data(p, "flow-host-address", cases[i].address, cases[i].length);
		xpc_dictionary_set_int64(p, "flow-host-port", cases[i].port);
		xpc_dictionary_set_bool(p, "flow-multipath-requested", cases[i].multipath);
		if (cases[i].app != NULL)
			xpc_dictionary_set_data(p, "app-data", cases[i].app, strlen(cases[i].app));
		if (cases[i].unit != 0)
			xpc_dictionary_set_uint64(p, "aggregate_unit", cases[i].unit);
		printf("== %s\n", cases[i].name);
		xpc_object_t t = session_policy_copy_flow_divert_token_with_key(9, p, "com.example.app", key);
		data_line("keyed", t);
		if (t != NULL)
			data_line("app", session_copy_app_data_from_flow_divert_token(t));
		data_line("no key", session_policy_copy_flow_divert_token_with_key(9, p, NULL, NULL));
		data_line("null id", session_policy_copy_flow_divert_token(null_id, 3, p, "s"));
		data_line("no identifier", session_policy_copy_flow_divert_token(null_id, 3, p, NULL));
		for (session_mode = 0; session_mode < 3; session_mode++) {
			id[2] = i;
			data_line("manager", session_policy_copy_flow_divert_token(id, 3, p, "com.example.app"));
			usleep(20000);
		}
	}
	static const struct { const char *bytes; size_t length; } tokens[] = {
		{ "", 0 }, { "\x1f\0\0\0", 4 }, { "\x1f\0\0\0\0", 5 }, { "\x1f\0\0\0\2ab", 7 }, { "\x1f\0\0\0\3ab", 7 },
		{ "\x01\0\0\0\0\x1f\0\0\0\1z", 11 }, { "\x01\0\0\0\x09z", 6 }, { "\x01\0\0\0\1z", 6 } };
	for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++)
		data_line("token", session_copy_app_data_from_flow_divert_token(xpc_data_create(tokens[i].bytes,
		    tokens[i].length)));
	int s = socket(AF_INET, SOCK_STREAM, 0);
	data_line("socket", session_copy_app_data_from_flow_divert_socket(s));
	data_line("socket", session_copy_app_data_from_flow_divert_socket(-1));
	close(s);
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 3 || (lib = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL)) == NULL) {
		printf("%s\n", argc < 3 ? "usage: networkextension_test SECTION LIBRARY" : dlerror());
		return 2;
	}
	static const struct {
		const char *name;
		void (*run)(void);
	} sections[] = { { "trie", trie }, { "simple", simple }, { "sockets", sockets },
	    { "data", data }, { "helper", helper },
	    { "uuids", uuids },
	    { "session", session },
	    { "ondemand", ondemand },
	    { "drop", drop },
	    { "flow", flow } };
	for (size_t i = 0; i < sizeof(sections) / sizeof(sections[0]); i++)
		if (strcmp(argv[1], "all") == 0 || strcmp(argv[1], sections[i].name) == 0)
			sections[i].run();
	return 0;
}
