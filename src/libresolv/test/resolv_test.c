/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Differential test of libresolv: packing, parsing, printing, base64, a query answered by a name server of its own on
 * 127.0.0.1 (a thread here, so nothing outside is needed).  The output must be the same with Apple's library and with ours.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <dlfcn.h>
#include <dns.h>
#include <dns_util.h>
#include <netdb.h>
#include <pthread.h>
#include <resolv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
hex(const char *what, const void *p, int n)
{
	printf("%s %d:", what, n);
	for (int i = 0; i < n; i++)
		printf("%02x", ((const unsigned char *)p)[i]);
	printf("\n");
}

/* the name server: one A record, TTL 300, 192.0.2.7, for every question */
static void *
serve(void *arg)
{
	int s = *(int *)arg;
	for (;;) {
		unsigned char p[1500];
		struct sockaddr_in from;
		socklen_t fl = sizeof from;
		ssize_t n = recvfrom(s, p, sizeof p - 32, 0, (struct sockaddr *)&from, &fl);
		if (n < 12)
			return NULL;
		int i = 12;
		while (i < n && p[i])
			i += p[i] + 1;
		i += 5;				/* root label, type, class */
		if (i > n)
			continue;
		static const unsigned char rr[] = { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7 };
		p[2] = 0x85; p[3] = 0x80;	/* response, authoritative, recursion */
		p[6] = 0; p[7] = 1; p[8] = p[9] = p[10] = p[11] = 0;
		memcpy(p + i, rr, sizeof rr);
		sendto(s, p, i + sizeof rr, 0, (struct sockaddr *)&from, fl);
	}
}

int
main(void)
{
	static const char *const names[] = { "example.com", "example.com.", "a.b.c.d.example.org", "xn--nxasmq6b.com", "a\\.b.example",
		"a\\032b.example", "", ".", "bad..name", "_sip._tcp.example.com",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com" };
	unsigned char buf[2048], wire[NS_MAXCDNAME];
	char text[NS_MAXDNAME * 2];
	const unsigned char *ptrs[64] = { buf, NULL };
	Dl_info di;

	if (dladdr((void *)res_mkquery, &di))
		fprintf(stderr, "res_mkquery from %s\n", di.dli_fname);

	/* names: text to wire and back, compression */
	unsigned char *cp = buf;
	for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
		int n = ns_name_pton(names[i], wire, sizeof wire);
		printf("pton '%s' %d\n", names[i], n);
		int c = dn_comp(names[i], cp, (int)(buf + sizeof buf - cp), (unsigned char **)ptrs, (unsigned char **)ptrs + 63);
		hex(" dn_comp", cp, c > 0 ? c : 0);
		if (c > 0) {
			int x = dn_expand(buf, buf + sizeof buf, cp, text, sizeof text);
			printf(" dn_expand %d '%s' skip %d\n", x, x > 0 ? text : "", dn_skipname(cp, buf + sizeof buf));
			cp += c;
		}
		printf(" hnok %d dnok %d mailok %d ownok %d labels %d\n", res_hnok(names[i]), res_dnok(names[i]),
		    res_mailok(names[i]), res_ownok(names[i]), dn_count_labels(names[i]));
	}
	printf("samedomain %d %d subdomain %d\n", ns_samedomain("a.example.com", "example.com"),
	    ns_samedomain("example.com", "a.example.com"), ns_subdomain("a.example.com", "example.com"));

	/* numbers and the printers */
	for (int i = 0; i <= 260; i++)
		printf("type %d %s class %s rcode %s\n", i, p_type(i), p_class(i % 6), p_rcode(i % 24));
	static const unsigned long times[] = { 0, 1, 59, 3600, 86400, 604800, 1234567, 4294967295u };
	for (size_t i = 0; i < sizeof times / sizeof *times; i++) {
		unsigned long ttl = 0;
		char f[64];
		ns_format_ttl(times[i], f, sizeof f);
		int r = ns_parse_ttl(f, &ttl);
		printf("ttl %lu '%s' %d %lu '%s' '%s'\n", times[i], f, r, ttl, p_time((u_int32_t)times[i]), p_secstodate(times[i]));
	}
	/* base64 */
	static const char data[] = "pearOS\0\1\2\3\xff\xfe";
	for (size_t n = 0; n <= sizeof data; n++) {
		char b[64];
		unsigned char d[64];
		int e = b64_ntop((const unsigned char *)data, n, b, sizeof b);
		int m = b64_pton(b, d, sizeof d);
		printf("b64 %d %s %d %d\n", e, b, m, m > 0 ? memcmp(d, data, m) : 0);
	}

	/* a resolver of its own pointed at the server thread */
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in sin = { .sin_len = sizeof sin, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t sl = sizeof sin;
	if (bind(s, (struct sockaddr *)&sin, sizeof sin) || getsockname(s, (struct sockaddr *)&sin, &sl))
		return 1;
	pthread_t th;
	pthread_create(&th, NULL, serve, &s);
	struct __res_state st;
	memset(&st, 0, sizeof st);
	printf("ninit %d\n", res_ninit(&st));
	union res_9_sockaddr_union addr;
	memset(&addr, 0, sizeof addr);
	addr.sin = sin;
	res_setservers(&st, &addr, 1);
	st.options &= ~(RES_DNSRCH | RES_DEFNAMES);
	st.retrans = 2; st.retry = 2;
	unsigned char q[512], a[1024];
	int ql = res_nmkquery(&st, ns_o_query, "host.example", ns_c_in, ns_t_a, NULL, 0, NULL, q, sizeof q);
	if (ql > 2)
		hex("mkquery", q + 2, ql - 2);	/* without the random id */
	int al = res_nquery(&st, "host.example", ns_c_in, ns_t_a, a, sizeof a);
	printf("nquery %d herr %d\n", al, st.res_h_errno);
	if (al > 2) {
		hex("answer", a + 2, al - 2);
		ns_msg msg;
		printf("initparse %d qd %d an %d rd %d aa %d\n", ns_initparse(a, al, &msg), ns_msg_count(msg, ns_s_qd),
		    ns_msg_count(msg, ns_s_an), ns_msg_getflag(msg, ns_f_rd), ns_msg_getflag(msg, ns_f_aa));
		ns_rr rr;
		for (int sec = ns_s_qd; sec <= ns_s_an; sec++)
			if (ns_parserr(&msg, sec, 0, &rr) == 0) {
				printf("rr %s %d %d %u %d\n", ns_rr_name(rr), ns_rr_type(rr), ns_rr_class(rr), sec ? ns_rr_ttl(rr) : 0,
				    sec ? ns_rr_rdlen(rr) : 0);
				if (sec && ns_sprintrr(&msg, &rr, NULL, NULL, text, sizeof text) > 0)
					printf("sprintrr %s\n", text);
			}
		dns_reply_t *rep = dns_parse_packet((char *)a, al);
		if (rep) {
			fflush(stdout);
			rep->header->xid = 0;
			dns_print_reply(rep, stdout, 0xffff);
			dns_free_reply(rep);
		}
	}
	res_ndestroy(&st);
	for (int i = 0; i < 40; i++) {
		const char *s2 = dns_type_string(i);
		uint16_t t = 0;
		int32_t r = s2 ? dns_type_number(s2, &t) : -1;
		printf("dns_type %d %s %d %u\n", i, s2 ? s2 : "-", r, t);
	}
	return 0;
}
