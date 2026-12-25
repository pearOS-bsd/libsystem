/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The SPI of libsystem_dnssd newer than the published client stub.  The program is its own mDNSResponder (DNSSD_UDS_PATH): it
 * prints every byte a call sends and answers it, so two libraries can be compared without a daemon.
 * Apple's library reads DNSSD_UDS_PATH only when issetugid(), so connect() is interposed: built with -DINTERPOSE this file is the
 * library to insert.
 *   DYLD_INSERT_LIBRARIES=interpose.dylib dnssd_spi_test LIB.dylib
 */
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <arpa/inet.h>

#ifdef INTERPOSE
static int
pear_connect(int fd, const struct sockaddr *a, socklen_t len)
{
	const char *to = getenv("DNSSD_UDS_PATH");
	const struct sockaddr_un *u = (const struct sockaddr_un *)a;
	if (to && a && a->sa_family == AF_UNIX && !strcmp(u->sun_path, "/var/run/mDNSResponder")) {
		struct sockaddr_un mine = { .sun_family = AF_UNIX };
		strlcpy(mine.sun_path, to, sizeof mine.sun_path);
		return connect(fd, (struct sockaddr *)&mine, sizeof mine);
	}
	return connect(fd, a, len);
}
/* Apple's calls connect$NOCANCEL */
extern int connect_nocancel(int, const struct sockaddr *, socklen_t) __asm("_connect$NOCANCEL");
__attribute__((used, section("__DATA,__interpose"))) static const void *interpose[] = { (void *)pear_connect, (void *)connect_nocancel,
	(void *)pear_connect, (void *)connect };
#else

static int listener;

static int
read_all(int fd, void *p, size_t n)
{
	for (char *c = p; n;) {
		ssize_t r = read(fd, c, n);
		if (r <= 0) return 0;
		c += r;
		n -= (size_t)r;
	}
	return 1;
}

static void
dump(const char *what, const uint8_t *p, size_t n)
{
	printf("  %s %zu:", what, n);
	for (size_t i = 0; i < n; i++) printf(" %02x", p[i]);
	printf("\n");
}

/* one request: header (context not printed: it is a pointer) and body; answer "no error" */
static int
serve(int fd)
{
	uint32_t h[7];
	uint8_t body[70000];
	if (!read_all(fd, h, sizeof h)) return 0;
	uint32_t n = ntohl(h[1]);
	if (n > sizeof body || !read_all(fd, body, n)) return 0;
	printf("  request version %u op %u flags %u index %u\n", ntohl(h[0]), ntohl(h[3]), ntohl(h[2]), h[6]);
	dump("body", body, n);
	uint32_t ok = 0;
	write(fd, &ok, 4);
	return 1;
}

/* a query answer "host" A 192.0.2.7, ttl 9, with validation data in a trailing TLV */
static void
answer(int fd)
{
	static const uint8_t body[] = { 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 'h', 'o', 's', 't', 0, 0, 1, 0, 1, 0, 4, 192, 0, 2, 7,
		0, 0, 0, 9, 0, 7, 0, 3, 'v', 'a', 'l' };
	uint32_t h[7] = { htonl(1), htonl(sizeof body), htonl(2), htonl(68), 0, 0, 0 };
	write(fd, h, sizeof h);
	write(fd, body, sizeof body);
}

static int conn = -1;
static void *
server(void *arg)
{
	conn = accept(listener, NULL, NULL);
	serve(conn);
	return arg;
}

#define SYM(ret, name, ...) ret (*name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(h, #name); if (!name) { printf("no %s\n", #name); return 1; }
typedef void *ref_t, *attr_t;

static int32_t (*process)(ref_t);
static void (*deallocate)(ref_t);
static const void *(*get_validation)(ref_t, size_t *);

static void
query_cb(ref_t ref, uint32_t flags, uint32_t ifindex, int32_t err, const char *name, uint16_t type, uint16_t cls, uint16_t rdlen,
    const void *rdata, uint32_t ttl, void *ctx)
{
	size_t n = 99;
	const void *v = get_validation(ref, &n);
	printf("  answer %s type %u rdlen %u ttl %u err %d validation %zu %.*s\n", name, type, rdlen, ttl, err, n, (int)n, v ? (const char *)v : "-");
}

#define CALL(label, expr) do { printf("%s\n", label); pthread_t t; pthread_create(&t, NULL, server, NULL); \
	int32_t e = (expr); printf(" returns %d\n", e); if (e && conn < 0) pthread_cancel(t); pthread_join(t, NULL); } while (0)
#define DONE() do { if (ref) deallocate(ref); ref = NULL; if (conn >= 0) close(conn); conn = -1; } while (0)

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	char path[64];
	snprintf(path, sizeof path, "/tmp/dnssd_spi_%d", getpid());
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	strlcpy(a.sun_path, path, sizeof a.sun_path);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	unlink(path);
	if (bind(listener, (struct sockaddr *)&a, sizeof a) || listen(listener, 4)) { perror("bind"); return 1; }
	setenv("DNSSD_UDS_PATH", path, 1);
	void *h = dlopen(argc > 1 ? argv[1] : "/usr/lib/system/libsystem_dnssd.dylib", RTLD_NOW | RTLD_LOCAL);
	if (!h) { printf("%s\n", dlerror()); return 1; }

	SYM(attr_t, DNSServiceAttributeCreate, void)
	SYM(attr_t, DNSServiceAttrCreate, void)
	SYM(void, DNSServiceAttrFree, attr_t)
	SYM(void, DNSServiceAttributeDeallocate, attr_t)
	SYM(int32_t, DNSServiceAttributeSetAAAAPolicy, attr_t, uint32_t)
	SYM(int32_t, DNSServiceAttributeSetHostKeyHash, attr_t, uint32_t)
	SYM(int32_t, DNSServiceAttributeSetTimestamp, attr_t, uint32_t)
	SYM(int32_t, DNSServiceAttributeSetResolverOverride, attr_t, const uint8_t *)
	SYM(int32_t, DNSServiceAttrSetFailoverPolicy, attr_t, uint32_t)
	SYM(int32_t, DNSServiceAttrSetValidationPolicy, attr_t, uint32_t)
	SYM(int32_t, DNSServiceAttrSetValidationData, attr_t, const void *, size_t)
	SYM(int32_t, DNSServiceBrowseEx, ref_t *, uint32_t, uint32_t, const char *, const char *, attr_t, void *, void *)
	SYM(int32_t, DNSServiceResolveEx, ref_t *, uint32_t, uint32_t, const char *, const char *, const char *, attr_t, void *, void *)
	SYM(int32_t, DNSServiceQueryRecordEx, ref_t *, uint32_t, uint32_t, const char *, uint16_t, uint16_t, attr_t, void *, void *)
	SYM(int32_t, DNSServiceGetAddrInfoEx, ref_t *, uint32_t, uint32_t, uint32_t, const char *, attr_t, void *, void *)
	SYM(int32_t, DNSServiceCreateDelegateConnection, ref_t *, int32_t, uint8_t *)
	SYM(int32_t, PeerConnectionRelease, uint32_t, const char *, const char *, const char *)
	SYM(int32_t, DNSServiceSetResolverDefaults, const void *, size_t, bool)
	process = dlsym(h, "DNSServiceProcessResult");
	deallocate = dlsym(h, "DNSServiceRefDeallocate");
	get_validation = dlsym(h, "DNSServiceGetValidationData");

	static const char *const constants[] = { "kDNSServiceAttrAllowFailover", "kDNSServiceAttrValidationRequired", "kDNSServiceAttributeAAAAFallback" };
	for (int i = 0; i < 3; i++) {
		uint8_t *k = dlsym(h, constants[i]);
		if (k) dump(constants[i], k, 0x30);
	}
	static const uint8_t uuid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	attr_t at = DNSServiceAttributeCreate();
	ref_t ref = NULL;
	void *cb = (void *)query_cb;
	for (int round = 0; round < 3; round++) {
		attr_t use = round ? at : NULL;
		if (round == 2) {
			printf("set %d", DNSServiceAttributeSetAAAAPolicy(at, 1));
			printf(" %d", DNSServiceAttributeSetHostKeyHash(at, 0x11223344));
			printf(" %d", DNSServiceAttributeSetTimestamp(at, 0x55667788));
			printf(" %d", DNSServiceAttributeSetResolverOverride(at, uuid));
			printf(" %d", DNSServiceAttrSetFailoverPolicy(at, 3));
			printf(" %d", DNSServiceAttrSetValidationData(at, "abc", 70000));
			printf(" %d", DNSServiceAttrSetValidationData(at, "abcde", 5));
			printf(" %d\n", DNSServiceAttrSetValidationPolicy(at, 7));
		}
		printf("== round %d\n", round);
		CALL("browse", DNSServiceBrowseEx(&ref, 0, 0, "_pear._tcp", "local", use, cb, NULL)); DONE();
		CALL("resolve", DNSServiceResolveEx(&ref, 0, 0, "n", "_pear._tcp", "local", use, cb, NULL)); DONE();
		CALL("query", DNSServiceQueryRecordEx(&ref, 0, 0, "host.local", 16, 1, use, cb, NULL)); DONE();
		CALL("addrinfo", DNSServiceGetAddrInfoEx(&ref, 0, 0, 3, "host.local", use, cb, NULL)); DONE();
	}
	/* the constants as attributes, and an empty one from the older name */
	CALL("query allow failover", DNSServiceQueryRecordEx(&ref, 0, 0, "h", 16, 1, dlsym(h, "kDNSServiceAttrAllowFailover"), cb, NULL)); DONE();
	CALL("query validation required", DNSServiceQueryRecordEx(&ref, 0, 0, "h", 16, 1, dlsym(h, "kDNSServiceAttrValidationRequired"), cb, NULL)); DONE();
	attr_t old = DNSServiceAttrCreate();
	CALL("query new attribute", DNSServiceQueryRecordEx(&ref, 0, 0, "h", 16, 1, old, cb, NULL));
	answer(conn);
	printf(" process %d\n", process(ref));
	DONE();
	DNSServiceAttrFree(old);

	printf("defaults %d", DNSServiceSetResolverDefaults("xx", 0x8001, true));
	printf(" %d\n", DNSServiceSetResolverDefaults("plist", 5, true));
	CALL("browse with defaults", DNSServiceBrowseEx(&ref, 0, 0, "_pear._tcp", NULL, NULL, cb, NULL)); DONE();
	CALL("addrinfo with defaults", DNSServiceGetAddrInfoEx(&ref, 0, 0, 3, "h", NULL, cb, NULL)); DONE();
	CALL("resolve with defaults", DNSServiceResolveEx(&ref, 0, 0, "n", "_pear._tcp", "local", NULL, cb, NULL)); DONE();
	printf("defaults %d\n", DNSServiceSetResolverDefaults(NULL, 0, false));
	CALL("query with defaults and attribute", DNSServiceQueryRecordEx(&ref, 0, 0, "h", 16, 1, at, cb, NULL)); DONE();

	CALL("release", PeerConnectionRelease(0x40, "name", "_pear._tcp", "local"));
	DONE();
	printf("release nulls %d\n", PeerConnectionRelease(0, NULL, "a", "b"));
	printf("delegate null %d\n", DNSServiceCreateDelegateConnection(NULL, 0, NULL));
	/* a delegate connection: the connection request is what reaches the daemon */
	CALL("delegate", DNSServiceCreateDelegateConnection(&ref, 0, (uint8_t *)uuid));
	printf(" ref %d\n", ref != NULL);
	DONE();
	size_t n = 5;
	printf("validation of nothing %d %zu\n", get_validation(NULL, &n) != NULL, n);
	DNSServiceAttributeDeallocate(at);
	unlink(path);
	return 0;
}
#endif
