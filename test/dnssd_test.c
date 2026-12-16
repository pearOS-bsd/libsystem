/* SPDX-License-Identifier: BSD-2-Clause: the dns_sd.h API against the system's mDNSResponder: TXT records (pure library code), error strings, full names, a query for
 * localhost, a registration that is browsed and resolved again.  Prints what it gets so that two libsystem_dnssd can be compared. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <dns_sd.h>
#include <sys/select.h>
#include <sys/time.h>
#include <arpa/inet.h>

static int pump(DNSServiceRef r, int ms, volatile int *done)
{	/* process results until *done or the time is up */
	int fd = DNSServiceRefSockFD(r);
	for (int waited = 0; waited < ms && !*done; waited += 100) {
		fd_set s; FD_ZERO(&s); FD_SET(fd, &s); struct timeval tv = { 0, 100000 };
		if (select(fd + 1, &s, NULL, NULL, &tv) > 0 && DNSServiceProcessResult(r) != kDNSServiceErr_NoError) return -1;
	}
	return *done ? 0 : 1;
}
static volatile int q_done, q_count, reg_done, browse_found, resolve_done;
static void q_cb(DNSServiceRef r, DNSServiceFlags f, uint32_t ifi, DNSServiceErrorType e, const char *name, uint16_t type, uint16_t cls, uint16_t len, const void *rd, uint32_t ttl, void *c)
{
	if (e == kDNSServiceErr_NoError && type == kDNSServiceType_A && len == 4 && (f & kDNSServiceFlagsAdd)) { char b[32]; inet_ntop(AF_INET, rd, b, sizeof b); printf("  query A %s -> %s class %d\n", name, b, cls); q_count++; }
	if (!(f & kDNSServiceFlagsMoreComing) && q_count) q_done = 1;
}
static void reg_cb(DNSServiceRef r, DNSServiceFlags f, DNSServiceErrorType e, const char *name, const char *type, const char *domain, void *c)
{ if (e == kDNSServiceErr_NoError && (f & kDNSServiceFlagsAdd)) { printf("  registered %s %s\n", name, type); reg_done = 1; } else if (e) printf("  register error %d\n", e); }
static void br_cb(DNSServiceRef r, DNSServiceFlags f, uint32_t ifi, DNSServiceErrorType e, const char *name, const char *type, const char *domain, void *c)
{ if (e == kDNSServiceErr_NoError && (f & kDNSServiceFlagsAdd) && !strcmp(name, "pear-dnssd-test")) { browse_found = 1; } }
static void res_cb(DNSServiceRef r, DNSServiceFlags f, uint32_t ifi, DNSServiceErrorType e, const char *full, const char *host, uint16_t port, uint16_t txtLen, const unsigned char *txt, void *c)
{
	if (e) return;
	uint8_t vl = 0; const void *v = TXTRecordGetValuePtr(txtLen, txt, "path", &vl);
	printf("  resolved port %d txt count %d path=%.*s\n", ntohs(port), TXTRecordGetCount(txtLen, txt), v ? vl : 0, v ? (const char *)v : "");
	resolve_done = 1;
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "who")) { Dl_info d; if (dladdr((void *)DNSServiceQueryRecord, &d)) printf("DNSServiceQueryRecord from %s\n", d.dli_fname); return 0; }
	/* pure library code */
	char buf[256]; TXTRecordRef t; TXTRecordCreate(&t, sizeof buf, buf);
	printf("set a: %d\n", TXTRecordSetValue(&t, "path", 4, "/index"));
	printf("set b: %d\n", TXTRecordSetValue(&t, "flag", 0, NULL));
	printf("set c: %d\n", TXTRecordSetValue(&t, "k=v", 1, "x"));
	printf("set d: %d\n", TXTRecordSetValue(&t, "empty", 0, ""));
	printf("length %d count %d contains path %d contains nope %d\n", TXTRecordGetLength(&t), TXTRecordGetCount(TXTRecordGetLength(&t), TXTRecordGetBytesPtr(&t)),
	    TXTRecordContainsKey(TXTRecordGetLength(&t), TXTRecordGetBytesPtr(&t), "path"), TXTRecordContainsKey(TXTRecordGetLength(&t), TXTRecordGetBytesPtr(&t), "nope"));
	for (int i = 0; i < 4; i++) {
		char key[32]; uint8_t vl = 0; const void *v = NULL;
		int e = TXTRecordGetItemAtIndex(TXTRecordGetLength(&t), TXTRecordGetBytesPtr(&t), i, sizeof key, key, &vl, &v);
		printf("item %d: err %d key %s len %d value %.*s\n", i, e, key, vl, v ? vl : 0, v ? (const char *)v : "");
	}
	printf("remove flag: %d, remove nope: %d, count now %d\n", TXTRecordRemoveValue(&t, "flag"), TXTRecordRemoveValue(&t, "nope"), TXTRecordGetCount(TXTRecordGetLength(&t), TXTRecordGetBytesPtr(&t)));
	TXTRecordDeallocate(&t);
	char full[1010]; int rc = DNSServiceConstructFullName(full, "My Service", "_http._tcp.", "local.");
	printf("full name: %d %s\n", rc, rc == 0 ? full : "");
	rc = DNSServiceConstructFullName(full, NULL, "_http._tcp.", "local."); printf("full name no instance: %d %s\n", rc, rc == 0 ? full : "");
	rc = DNSServiceConstructFullName(full, "a.b", "_x._udp", "example.com."); printf("full name with dot: %d %s\n", rc, rc == 0 ? full : "");
	rc = DNSServiceConstructFullName(full, "x", "notaservice", "local."); printf("full name bad type: %d\n", rc);

	/* the daemon */
	DNSServiceRef q = NULL;
	rc = DNSServiceQueryRecord(&q, 0, 0, "localhost.", kDNSServiceType_A, kDNSServiceClass_IN, q_cb, NULL);
	printf("query create: %d\n", rc);
	if (rc == 0) { printf("query pump: %d count>0 %d\n", pump(q, 8000, &q_done), q_count > 0); DNSServiceRefDeallocate(q); }
	DNSServiceRef conn = NULL; rc = DNSServiceCreateConnection(&conn); printf("connection: %d sockfd valid %d\n", rc, rc == 0 && DNSServiceRefSockFD(conn) >= 0);
	if (conn) DNSServiceRefDeallocate(conn);
	DNSServiceRef reg = NULL; TXTRecordRef rt; char rb[64]; TXTRecordCreate(&rt, sizeof rb, rb); TXTRecordSetValue(&rt, "path", 5, "/pear");
	rc = DNSServiceRegister(&reg, 0, 0, "pear-dnssd-test", "_pear-test._tcp", NULL, NULL, htons(45678), TXTRecordGetLength(&rt), TXTRecordGetBytesPtr(&rt), reg_cb, NULL);
	printf("register create: %d\n", rc);
	if (rc == 0) {
		printf("register pump: %d\n", pump(reg, 8000, &reg_done));
		DNSServiceRef br = NULL; rc = DNSServiceBrowse(&br, 0, 0, "_pear-test._tcp", NULL, br_cb, NULL);
		printf("browse create: %d\n", rc);
		if (rc == 0) { int tries = 0; while (!browse_found && tries++ < 80) { int d = 0; pump(br, 100, &d); } printf("browse found: %d\n", browse_found); DNSServiceRefDeallocate(br); }
		if (browse_found) {
			DNSServiceRef rs = NULL; rc = DNSServiceResolve(&rs, 0, 0, "pear-dnssd-test", "_pear-test._tcp", "local.", res_cb, NULL);
			printf("resolve create: %d\n", rc);
			if (rc == 0) { printf("resolve pump: %d\n", pump(rs, 8000, &resolve_done)); DNSServiceRefDeallocate(rs); }
		}
		DNSServiceRefDeallocate(reg);
	}
	TXTRecordDeallocate(&rt);
	return 0;
}
